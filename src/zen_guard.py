"""Zen Guard for Windows: watches OpenCode's log for quota walls and rotates /64."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

# Ensure local script and bundled directories are resolvable
_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))
_SCRIPTS = Path(os.environ.get("LOCALAPPDATA", "")) / "winhop" / "scripts"
if _SCRIPTS.is_dir() and str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

from ouc_common import (
    DEST_DIR,
    GUARD_LOG_FILE,
    GUARD_STATE_FILE,
    MUTEX_GUARD,
    OPENCODE_LOG_FILE,
    acquire_mutex,
    append_log,
    ensure_dirs,
    find_warp_cli,
    get_egress_v6,
    get_warp_local_v6,
    hop_once,
    bump_egress_epoch,
    keeper_pause_ctx,
    next_free_reset,
    normalize_v6_64,
    trace_via_socks,
    warp_path_leaking,
)

POLL_SECONDS = 4        # was 10: see a wall sooner
COOLDOWN_SECONDS = 25   # was 75: normal rotation pace
# If the limit comes back this soon after a new IP, that IP was already used up (shared addresses: WARP,
# Tor and proxy IPs are used by many people, and each one only has so many free messages per day).
# Then we look for the next address right away instead of waiting the normal cooldown, up to
# FAILED_HOPS_MAX in a row, and only then pause.
REWALL_SECONDS = 180
FAILED_HOPS_MAX = 40    # was 15: keep hunting much longer before pausing
HUNT_GAP_SECONDS = 5    # was 12: minimum gap between two quick tries
BACKOFF_SECONDS = 60    # was 180: shorter pause after a full failed run
TOR_TRIES = 4
# How many chats may get a 'continue' on one address. Each one starts a real model request, and one
# address only has so many free messages: sending 16 at once burned a fresh address in 7-8 s.
RESUME_PER_IP_MAX = 3
HEARTBEAT_FILE = GUARD_LOG_FILE.parent / "heartbeat.txt"
KICK_FILE = GUARD_LOG_FILE.parent / "kick"   # written by the app's "Try now" / "Try Tor": end the pause now
RESCUE_FILE = GUARD_LOG_FILE.parent / "rescue"  # written by the app's "chats are stopped at the limit" fix
SETTINGS_FILE = DEST_DIR / "app_settings.json"  # read directly: the worker must not import the UI modules


def _heartbeat() -> None:
    """Cheap liveness signal the app checks: a running but hung guard stops writing this."""
    try:
        HEARTBEAT_FILE.write_text(str(int(time.time())), encoding="utf-8")
    except Exception:
        pass
MAX_HOP_TRIES = 12
BLACKLIST_MAX = 200
MAX_READ_BYTES = 50_000_000


def _default_state(offset: int = 0) -> dict:
    return {
        "blacklist": [],
        "offset": offset,
        "last_hop": 0,
        "hops": 0,
        "current": "",
        "pending": {},   # chats that hit the limit and still need a 'continue': {sessionID: first seen}
        "resumed": {},   # when each chat last got a 'continue' from us: {sessionID: time}
        "failed_hops": 0,   # new IPs that ran into the limit again almost immediately
        "backoff_until": 0, # while set, don't rotate: it would just loop
        "hop_counted": 0,   # last rotation already counted as a failed hop
        "backoff_logged": 0,
        "pause_started": 0, # when the current rotation pause began
        "day_key": 0,       # next_free_reset() of the free-limit day day_hops counts
        "day_hops": 0,      # new addresses tried since the last daily reset (for the "Used IPs" summary)
    }


def _count_new_ip(state: dict, now: float | None = None) -> None:
    """Count one more new address for today's summary. "Today" = since the last daily reset (~01:05 UTC)."""
    day = int(next_free_reset(now))
    if int(state.get("day_key", 0) or 0) != day:
        state["day_key"] = day
        state["day_hops"] = 0
    state["day_hops"] = int(state.get("day_hops", 0) or 0) + 1


def _load_state() -> dict:
    if not GUARD_STATE_FILE.is_file():
        offset = OPENCODE_LOG_FILE.stat().st_size if OPENCODE_LOG_FILE.is_file() else 0
        state = _default_state(offset)
        _save_state(state)
        return state
    try:
        data = json.loads(GUARD_STATE_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {**_default_state(), **data}
    except Exception:
        pass
    return _default_state()


def _save_state(state: dict) -> None:
    try:
        GUARD_STATE_FILE.write_text(json.dumps(state), encoding="utf-8")
    except Exception:
        pass


PENDING_MAX_AGE = 30 * 60   # forget chats that hit the limit longer ago than this
STUCK_LOOKBACK = 30 * 60    # at start-up, chats that ended on the free limit this recently still need help


def _stuck_sessions(max_age: int = STUCK_LOOKBACK, min_age: int = 0) -> list[str]:
    """Chats whose last run ended on the free limit in the last max_age seconds.

    The guard only watches opencode.log for *new* lines, so a limit hit while it wasn't running (winhop
    installed on a PC that was already at the limit, or during an update/restart) was never fixed: the
    chats stayed stuck and the panel said "Everything is working". OpenCode writes an 'idle' row when a
    run ends; if a chat's latest one is the free-limit error, that chat is still waiting.
    """
    db = Path.home() / ".local" / "share" / "opencode" / "opencode.db"
    if not db.is_file():
        return []
    try:
        import sqlite3
        con = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=3.0)
        try:
            rows = con.execute(
                # The chat's very latest row (any type) must be that 'idle': if anything came after it,
                # a new run already started (a 'continue' went through) and the chat isn't stuck.
                "SELECT m.session_id, m.data FROM session_message m JOIN ("
                "  SELECT session_id, MAX(seq) AS s FROM session_message WHERE session_id IN ("
                "    SELECT DISTINCT session_id FROM session_message WHERE type = 'idle' AND time_created >= ?"
                "  ) GROUP BY session_id"
                ") last ON m.session_id = last.session_id AND m.seq = last.s"
                " WHERE m.type = 'idle' AND m.time_created >= ? AND m.time_created <= ?"
                " AND EXISTS (SELECT 1 FROM session_v2 s WHERE s.id = m.session_id)",
                ((time.time() - max_age) * 1000, (time.time() - max_age) * 1000,
                 (time.time() - min_age) * 1000)).fetchall()
        finally:
            con.close()
    except Exception:
        return []  # older OpenCode without this table: nothing to do
    return [str(sid) for sid, data in rows if sid and "provider.free-limit" in str(data or "")]


def _rescue_stuck_at_start(state: dict, warp_bin: str | None, asked: bool = False) -> None:
    """Fix a free limit that happened before the guard was running (see _stuck_sessions).

    asked=True: the user pressed the fix for "chats are stopped at the free limit" in the app. Then the
    normal cooldown doesn't apply and a rotation pause is ended, like "Try now".
    """
    try:
        now = int(time.time())
        if _maintenance_block():
            return
        if asked:
            if now < int(state.get("backoff_until", 0) or 0):
                state["backoff_until"] = 0
                state["failed_hops"] = 0
                state["backoff_logged"] = 0
                state["hop_counted"] = 0
        elif now < int(state.get("backoff_until", 0) or 0):
            return
        elif now - int(state.get("last_hop", 0) or 0) < COOLDOWN_SECONDS:
            return
        stuck = _stuck_sessions()
        if not stuck:
            if asked:
                append_log(GUARD_LOG_FILE, "asked to help chats stopped at the free limit, but none are stopped now")
            return
        if asked:
            append_log(GUARD_LOG_FILE, f"the user asked to help {len(stuck)} chat(s) stopped at the free limit — "
                                       f"getting a new IP and sending them 'continue'")
        else:
            append_log(GUARD_LOG_FILE, f"{len(stuck)} chat(s) were already stuck on the free limit when the guard "
                                       f"started — getting a new IP and sending them 'continue'")
        pending = state.setdefault("pending", {})
        for sid in stuck:
            pending.setdefault(sid, now)
        _save_state(state)
        _rotate(state, warp_bin)
    except Exception as exc:
        append_log(GUARD_LOG_FILE, f"start-up check failed: {exc}")


def _resumable(state: dict) -> list[str]:
    """Chats that hit the limit and haven't had a 'continue' since the last new IP."""
    last_hop = float(state.get("last_ok_hop", 0) or 0)
    resumed = state.get("resumed") or {}
    return [sid for sid in (state.get("pending") or {}) if float(resumed.get(sid, 0) or 0) < last_hop]


def _prune(state: dict) -> None:
    cutoff = time.time() - PENDING_MAX_AGE
    for key in ("pending", "resumed"):
        state[key] = {k: v for k, v in (state.get(key) or {}).items() if float(v or 0) >= cutoff}


def _dispatch_auto_resume(state: dict) -> None:
    """After a new IP: send 'continue' to the chats that hit the limit, only a few per address.

    Every 'continue' starts a real model request. Sending 16 at once used up a fresh address's free
    messages within seconds (16:43 today: 'sent 16 of 16', limit back after 7 s), so the guard blamed
    the address and rotated again. A few per address keeps quota for the rest; the rest follow after
    the next new IP.
    """
    try:
        from auto_resume import resume_active_session, is_auto_resume_enabled, clear_opencode_free_limit, session_exists

        # Always clear client-side free-limit locks immediately upon rotation
        clear_opencode_free_limit()

        pending = state.get("pending") or {}
        # Drop chats that no longer exist: `opencode run --session <unknown id>` CREATES a new session
        # instead of continuing one (OpenCode 2.3), so dead ids were spawning an empty chat per try.
        dead = [sid for sid in list(pending) if not session_exists(sid)]
        for sid in dead:
            pending.pop(sid, None)
        if dead:
            append_log(GUARD_LOG_FILE, f"dropped {len(dead)} queued chat(s) that no longer exist")
            _save_state(state)

        waiting = _resumable(state)
        # newest first: the chat the user was last working in gets the free messages
        waiting.sort(key=lambda sid: float(pending.get(sid, 0) or 0), reverse=True)
        sids = waiting[:RESUME_PER_IP_MAX]
        if is_auto_resume_enabled() and sids:
            time.sleep(3.0)  # the proxy closes OpenCode's old tunnels within ~2 s of the IP change
            ok, res_msg = resume_active_session(sids)
            left = len(waiting) - len(sids)
            note = f" — {left} more chat(s) wait for the next new IP" if left > 0 else ""
            append_log(GUARD_LOG_FILE, f"[auto-resume] Limit bypassed -> {res_msg}{note}")
        now = time.time()
        for sid in sids:
            state.setdefault("resumed", {})[sid] = now
            (state.get("pending") or {}).pop(sid, None)
        _prune(state)
        _save_state(state)
    except Exception as exc:
        append_log(GUARD_LOG_FILE, f"[auto-resume] note: {exc}")


def _blacklist_add(state: dict, addr: str) -> None:
    """Remember a used-up address until OpenCode's daily reset (a bit after 01:00 UTC)."""
    prefix = normalize_v6_64(addr)
    if not prefix:
        return
    now = time.time()
    until = {k: v for k, v in (state.get("burnt_until") or {}).items() if float(v or 0) > now}
    until[prefix] = next_free_reset(now)
    state["burnt_until"] = dict(list(until.items())[-BLACKLIST_MAX:])
    state["blacklist"] = list(state["burnt_until"].keys())


def _is_burnt(state: dict, addr: str) -> bool:
    prefix = normalize_v6_64(addr)
    if not prefix:
        return False
    return float((state.get("burnt_until") or {}).get(prefix, 0) or 0) > time.time()


def _note_wall(state: dict, now: int) -> bool:
    """Track walls that return right after a new IP and pause rotation when it's clearly a loop.

    Returns True while auto-rotation is paused (the caller should not rotate or resume).
    """
    backoff_until = int(state.get("backoff_until", 0) or 0)
    if backoff_until and now >= backoff_until:
        state["backoff_until"] = 0
        state["failed_hops"] = 0
        append_log(GUARD_LOG_FILE, "rotation pause is over — trying again on the next limit")
    if now < int(state.get("backoff_until", 0) or 0):
        if now - int(state.get("backoff_logged", 0) or 0) >= 60:
            state["backoff_logged"] = now
            _save_state(state)
            left = max(0, (int(state["backoff_until"]) - now) // 60)
            append_log(
                GUARD_LOG_FILE,
                f"limit seen again, but auto-rotation is paused for ~{left} more min "
                f"(new IPs kept hitting the limit immediately)",
            )
        return True

    last_hop = int(state.get("last_ok_hop", 0) or 0)
    if last_hop and now - last_hop <= REWALL_SECONDS:
        if int(state.get("hop_counted", 0) or 0) != last_hop:
            state["hop_counted"] = last_hop
            state["failed_hops"] = int(state.get("failed_hops", 0) or 0) + 1
            append_log(
                GUARD_LOG_FILE,
                f"limit came back {now - last_hop}s after the last IP change "
                f"(failed attempt {state['failed_hops']} of {FAILED_HOPS_MAX})",
            )
    elif last_hop:
        # The previous IP lasted long enough: this isn't a rotation loop.
        state["failed_hops"] = 0

    if int(state.get("failed_hops", 0) or 0) >= FAILED_HOPS_MAX:
        state["backoff_until"] = now + BACKOFF_SECONDS
        state["backoff_logged"] = now
        state["pause_started"] = now   # _auto_tor() only acts on a pause that starts on this wall
        append_log(
            GUARD_LOG_FILE,
            f"pausing auto-rotation for {BACKOFF_SECONDS // 60} min: the last "
            f"{FAILED_HOPS_MAX} new addresses hit the limit again immediately. "
            f"It will try one more address by itself after that; you can also press "
            f"'Get a new IP' or try Tor now.",
        )
    _save_state(state)
    return now < int(state.get("backoff_until", 0) or 0)


def _read_new_log_bytes(state: dict) -> tuple[bool, list[str]]:
    """(wall seen since the last offset?, sessionIDs of the chats that hit it)."""
    if not OPENCODE_LOG_FILE.is_file():
        return False, []
    try:
        size = OPENCODE_LOG_FILE.stat().st_size
    except OSError:
        return False, []

    offset = int(state.get("offset", 0) or 0)
    if size < offset:
        offset = 0

    delta = size - offset
    wall = False
    sessions: list[str] = []
    if 0 < delta < MAX_READ_BYTES:
        try:
            with OPENCODE_LOG_FILE.open("rb") as fh:
                fh.seek(offset)
                chunk = fh.read(delta).decode("utf-8", errors="replace")
            chunk_lower = chunk.lower()
            wall_patterns = (
                "quotaexceeded",
                "quota exceeded",
                "quota_exceeded",
                "free usage limit",
                "free usage exceeded",
                "rate limit exceeded",
                "rate_limit_exceeded",
                "429 too many requests",
                "free-tier usage limit",
                "too many requests",
                "exceeded your current quota",
                "usage limit reached",
                "credits exhausted",
                "status=429",
                "status: 429",
                "status 429",
                "code=429",
                "resource_exhausted",
                "ratelimit",
            )
            if any(p in chunk_lower for p in wall_patterns):
                wall = True
                try:
                    from auto_resume import session_id_in
                except Exception:
                    session_id_in = None
                if session_id_in:
                    for line in chunk.splitlines():
                        low = line.lower()
                        if any(p in low for p in wall_patterns):
                            sid = session_id_in(line)
                            if sid and sid not in sessions:
                                sessions.append(sid)
        except OSError:
            pass

    state["offset"] = size
    _save_state(state)
    return wall, sessions


def _rotate(state: dict, warp_bin: str | None, fresh: bool = False) -> None:
    """Get a new address in the current connection type and send 'continue' to the chats waiting.

    fresh=True: we only just switched to this connection type, so the current address never hit the
    limit and isn't added to the used-up list.
    """
    now = int(time.time())
    _heartbeat()

    # Detect active egress mode
    mode = "warp"
    try:
        from proxy_chain import get_egress_config
        mode = get_egress_config().get("mode", "warp")
    except Exception:
        pass

    # 1. Tor Network mode: new circuit, and check the new exit isn't one we already saw used up today
    if mode == "tor":
        try:
            from tor_manager import get_active_tor_target, rotate_tor_circuit
            target = get_active_tor_target()
            old_ip = trace_via_socks(target[0], target[1]).get("ip", "") if target else ""
            if fresh:
                append_log(GUARD_LOG_FILE, f"now on Tor (exit {old_ip or '?'}) — new circuit")
            else:
                append_log(GUARD_LOG_FILE, f"wall detected in Tor mode (exit {old_ip or '?'}) — new circuit")
            if old_ip and not fresh:
                _blacklist_add(state, old_ip)
            new_ip, msg = "", ""
            for attempt in range(1, TOR_TRIES + 1):
                _heartbeat()
                ok, msg = rotate_tor_circuit()
                target = get_active_tor_target()
                new_ip = trace_via_socks(target[0], target[1]).get("ip", "") if target else ""
                if not new_ip or (not _is_burnt(state, new_ip) and new_ip != old_ip):
                    break
                append_log(GUARD_LOG_FILE, f"try {attempt}: Tor exit {new_ip} was already used up today — another one")
                time.sleep(10)  # Tor ignores new-circuit requests closer than 10 s apart
            bump_egress_epoch()
            state["last_hop"] = now
            state["hops"] = int(state.get("hops", 0) or 0) + 1
            _count_new_ip(state)
            if new_ip:
                state["current"] = new_ip
            _save_state(state)
            append_log(GUARD_LOG_FILE, f"Tor rotated #{state['hops']}: {old_ip or '?'} -> {new_ip or '?'} ({msg})")
            state["last_ok_hop"] = time.time()
            _dispatch_auto_resume(state)
            return
        except Exception as exc:
            append_log(GUARD_LOG_FILE, f"Tor rotation error: {exc}")
            return

    # 2. Custom Proxy mode: cycle proxy node in pool
    if mode == "custom":
        append_log(GUARD_LOG_FILE, "wall detected in Custom Proxy mode — cycling proxy node")
        try:
            from proxy_chain import rotate_custom_proxy
            ok, msg = rotate_custom_proxy()
            bump_egress_epoch()
            state["last_hop"] = now
            state["hops"] = int(state.get("hops", 0) or 0) + 1
            _count_new_ip(state)
            _save_state(state)
            append_log(GUARD_LOG_FILE, f"Custom proxy rotated #{state['hops']}: {msg}")
            state["last_ok_hop"] = time.time()
            _dispatch_auto_resume(state)
            return
        except Exception as exc:
            append_log(GUARD_LOG_FILE, f"Custom proxy rotation error: {exc}")
            state["last_hop"] = now
            state["hops"] = int(state.get("hops", 0) or 0) + 1
            _save_state(state)
            return

    # 3. WARP / Clean Endpoint mode: rotate IPv6 /64 subnet
    if not warp_bin:
        append_log(GUARD_LOG_FILE, "wall detected but warp-cli is not installed for WARP rotation")
        return

    old_v6 = get_egress_v6(timeout=8.0) or (get_warp_local_v6() or "")
    old_prefix = normalize_v6_64(old_v6)
    append_log(GUARD_LOG_FILE, f"wall detected — rotating WARP /64 (was: {old_v6 or '?'})")
    _blacklist_add(state, old_v6)
    _save_state(state)

    new_v6 = ""
    with keeper_pause_ctx("zen-guard", seconds=300):
        for attempt in range(1, MAX_HOP_TRIES + 1):
            _heartbeat()
            cand = hop_once(warp_bin)
            if not cand:
                if warp_path_leaking(max_age=60):
                    # WARP says Connected but sends traffic out with the user's own IP. More hops won't
                    # change that, and "continue" would just hit the limit again on the real IP.
                    append_log(
                        GUARD_LOG_FILE,
                        f"try {attempt}: WARP is connected but traffic leaves with your own IP — "
                        f"not rotating further; OpenCode stays blocked until WARP is repaired",
                    )
                    break
                append_log(GUARD_LOG_FILE, f"try {attempt}: tunnel repair failed")
                continue
            if old_prefix and normalize_v6_64(cand) == old_prefix:
                append_log(
                    GUARD_LOG_FILE,
                    f"try {attempt}: WARP returned the same address again ({cand}) — not a new IP",
                )
                continue
            if _is_burnt(state, cand):
                append_log(
                    GUARD_LOG_FILE,
                    f"try {attempt}: cloudflare returned a blacklisted /64 ({cand}) — again",
                )
                continue
            new_v6 = cand
            break

        if not new_v6 and not warp_path_leaking(max_age=60):
            append_log(GUARD_LOG_FILE, "everything blacklisted — recycling oldest block")
            cand = hop_once(warp_bin)
            if cand:
                new_v6 = cand

    state["last_hop"] = now
    same_address = bool(old_prefix) and bool(new_v6) and normalize_v6_64(new_v6) == old_prefix
    if new_v6 and not same_address:
        state["current"] = new_v6
        state["hops"] = int(state.get("hops", 0) or 0) + 1
        _count_new_ip(state)
        _save_state(state)
        append_log(GUARD_LOG_FILE, f"rotated #{state['hops']}: {old_v6} -> {new_v6} ✓")
        try:
            from ouc_common import LANE_DIR
            (LANE_DIR / "edge_reroll").write_text(str(time.time()), encoding="utf-8")
        except Exception:
            pass
        state["last_ok_hop"] = time.time()
        _dispatch_auto_resume(state)
    elif same_address:
        # Don't send "continue" to the same limited IP: that is exactly the loop users were seeing.
        state["last_ok_hop"] = time.time()
        state["hop_counted"] = state["last_ok_hop"]
        state["failed_hops"] = int(state.get("failed_hops", 0) or 0) + 1
        _save_state(state)
        append_log(
            GUARD_LOG_FILE,
            f"rotation ended on the same address ({new_v6}) — chat left paused instead of looping",
        )
    else:
        _save_state(state)
        append_log(
            GUARD_LOG_FILE,
            "rotation failed — keeper will keep the tunnel alive, retrying next wall",
        )


_maint_logged = False


def _maintenance_block() -> bool:
    """winhop is in maintenance (set by the winhop dev team): don't rotate. Fails open on any error."""
    global _maint_logged
    try:
        from notices import blocked
        on = blocked()
    except Exception:
        on = False
    if on != _maint_logged:
        _maint_logged = on
        append_log(GUARD_LOG_FILE, "winhop is in maintenance: not rotating until it ends" if on
                   else "maintenance is over: rotating again")
    return on


def _end_pause(state: dict, warp_bin: str | None, now: int) -> bool:
    """Called every tick: if the rotation pause is over, try one fresh IP for the chats still waiting.

    Returns True when a rotation was attempted.
    """
    if not state.get("backoff_until") or now < int(state["backoff_until"]):
        return False
    state["backoff_until"] = 0
    state["failed_hops"] = 0
    state["backoff_logged"] = 0
    state["hop_counted"] = 0
    _save_state(state)
    append_log(GUARD_LOG_FILE, "rotation pause is over")
    if not state.get("pending"):
        return False
    append_log(
        GUARD_LOG_FILE,
        f"trying a fresh IP for {len(state['pending'])} chat(s) that are still waiting",
    )
    _rotate(state, warp_bin)
    return True


def _auto_tor_enabled() -> bool:
    """The app's "Switch to Tor by itself" setting (app_settings.json "auto_tor", on by default)."""
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        return bool(data.get("auto_tor", True)) if isinstance(data, dict) else True
    except Exception:
        return True


def _egress_mode() -> str:
    try:
        from proxy_chain import get_egress_config
        return str(get_egress_config().get("mode", "warp") or "warp")
    except Exception:
        return "warp"


def _tor_available() -> tuple[bool, str]:
    """Tor already running, or installed so it can start in seconds. (No download here: that can take minutes.)"""
    try:
        from tor_manager import find_tor_exe, get_active_tor_target
        if get_active_tor_target() or find_tor_exe():
            return True, ""
        return False, "Tor isn't installed yet"
    except Exception as exc:
        return False, f"couldn't check Tor ({exc})"


TOR_PREFETCH_AT = 5          # WARP addresses in a row that hit the limit before Tor is downloaded (in the background)
TOR_WAIT_MAX = 30 * 60       # how long a pause keeps waiting for that download to finish
_tor_dl: dict = {"thread": None, "ok": None, "msg": ""}


def _tor_downloading() -> bool:
    t = _tor_dl.get("thread")
    return bool(t and t.is_alive())


def _prefetch_tor(why: str) -> None:
    """Download Tor (~15 MB) in a background thread, so a later switch takes seconds instead of blocking the guard.

    Only when the auto-Tor setting is on, in WARP mode, Tor isn't there yet, and no download is running.
    A failed download is retried at most every 10 minutes.
    """
    if _tor_downloading() or not _auto_tor_enabled() or _egress_mode() not in ("warp", "clean"):
        return
    if _tor_available()[0]:
        return
    if _tor_dl.get("ok") is False and time.time() - float(_tor_dl.get("at", 0) or 0) < 600:
        return
    import threading

    def run() -> None:
        try:
            from tor_manager import download_and_extract_tor
            ok, msg = download_and_extract_tor()
        except Exception as exc:
            ok, msg = False, str(exc)
        _tor_dl.update(ok=ok, msg=msg, at=time.time())
        append_log(GUARD_LOG_FILE, f"Tor download {'finished' if ok else 'failed'}: {msg}")

    append_log(GUARD_LOG_FILE, f"{why} — downloading Tor (~15 MB) in the background, so winhop can switch to it "
                               f"by itself if WARP's addresses stay used up")
    _tor_dl.update(ok=None, msg="", at=time.time())
    t = threading.Thread(target=run, name="tor-download", daemon=True)
    _tor_dl["thread"] = t
    t.start()


def _auto_tor_when_ready(state: dict, warp_bin: str | None, now: int) -> bool:
    """A pause began while Tor was still downloading: switch as soon as it's ready (while the pause lasts)."""
    wanted = int(state.get("auto_tor_wanted", 0) or 0)
    if not wanted:
        return False
    if now - wanted > TOR_WAIT_MAX or now >= int(state.get("backoff_until", 0) or 0):
        state.pop("auto_tor_wanted", None)   # pause over: the normal "pause is over" path takes it from here
        _save_state(state)
        return False
    if _tor_downloading() or not _tor_available()[0]:
        return False
    state.pop("auto_tor_wanted", None)
    _save_state(state)
    return _auto_tor(state, warp_bin, now, [], waited=True)


def _auto_tor(state: dict, warp_bin: str | None, now: int, sessions: list[str], waited: bool = False) -> bool:
    """WARP's shared addresses are used up (the guard just paused): switch to Tor instead of waiting.

    Only when the pause starts on this wall, in WARP mode, with the setting on. The switch is marked as
    automatic (egress_mode.json "auto_tor_until" = the next daily reset) so _auto_tor_back() can undo it;
    a Tor switch the user made is never undone. If Tor can't start, the pause and the app's
    "Try Tor" notice stay exactly as before. Returns True when it switched (and rotated on Tor).
    """
    if (not waited and int(state.get("pause_started", 0) or 0) != now) or now >= int(state.get("backoff_until", 0) or 0):
        return False
    if _egress_mode() not in ("warp", "clean"):
        return False
    if not _auto_tor_enabled():
        append_log(GUARD_LOG_FILE, "not switching to Tor by itself: that setting is off in the app")
        return False
    ok, why = _tor_available()
    if not ok:
        pending = state.setdefault("pending", {})
        for sid in sessions:
            pending.setdefault(sid, now)
        _prefetch_tor("WARP's addresses are used up")
        if _tor_downloading():
            state["auto_tor_wanted"] = now
            _save_state(state)
            append_log(GUARD_LOG_FILE, "WARP's addresses are used up and Tor is still downloading — winhop switches "
                                       "to Tor by itself as soon as it's ready")
        else:
            _save_state(state)
            append_log(GUARD_LOG_FILE, f"WARP's addresses are used up, but winhop can't switch to Tor by itself: "
                                       f"{_tor_dl.get('msg') or why}. Waiting instead; 'Try Tor' in the app sets it up.")
        return False

    until = next_free_reset(now)
    back_at = time.strftime("%H:%M", time.localtime(until))
    append_log(GUARD_LOG_FILE, f"WARP's shared addresses are used up right now ({FAILED_HOPS_MAX} in a row hit the "
                               f"limit) — switching to Tor by itself instead of pausing. It goes back to WARP "
                               f"after the daily reset ({back_at}).")
    # Lift the pause while Tor starts, so the app doesn't announce a pause that isn't happening.
    backoff_until = int(state.get("backoff_until", 0) or 0)
    state.update(backoff_until=0, failed_hops=0, hop_counted=0, backoff_logged=0)
    pending = state.setdefault("pending", {})
    for sid in sessions:
        pending.setdefault(sid, now)
    _save_state(state)
    _heartbeat()
    try:
        from proxy_chain import switch_to_tor
        switched, msg = switch_to_tor(wait=True, auto_until=until)
    except Exception as exc:
        switched, msg = False, str(exc)
    _heartbeat()
    if not switched:
        state.update(backoff_until=max(backoff_until, int(time.time()) + 60), failed_hops=FAILED_HOPS_MAX,
                     backoff_logged=int(time.time()))
        _save_state(state)
        append_log(GUARD_LOG_FILE, f"couldn't start Tor ({msg}) — staying on WARP and waiting instead")
        return False
    state["auto_tor_at"] = int(time.time())
    _save_state(state)
    append_log(GUARD_LOG_FILE, f"switched to Tor by itself ({msg or 'Tor is running'}) — getting a Tor address "
                               f"and sending 'continue'")
    _rotate(state, warp_bin, fresh=True)
    return True


def _auto_tor_back(state: dict, now: float) -> bool:
    """After the daily reset, go back to WARP if (and only if) winhop switched to Tor by itself."""
    try:
        from proxy_chain import get_egress_config, switch_back_from_auto_tor
        cfg = get_egress_config()
        until = float(cfg.get("auto_tor_until", 0) or 0)
        if cfg.get("mode") != "tor" or not until or now < until:
            return False
        if not switch_back_from_auto_tor(now):
            return False
    except Exception as exc:
        append_log(GUARD_LOG_FILE, f"couldn't switch back to WARP: {exc}")
        return False
    state.update(backoff_until=0, failed_hops=0, hop_counted=0, backoff_logged=0)
    state.pop("auto_tor_at", None)
    _save_state(state)
    append_log(GUARD_LOG_FILE, "the free limit has reset for the day, so winhop switched back from Tor to WARP "
                               "(it had switched to Tor by itself)")
    return True


def main() -> int:
    ensure_dirs()
    mutex = acquire_mutex(MUTEX_GUARD)
    if mutex is None:
        return 0

    warp_bin = find_warp_cli()
    state = _load_state()
    append_log(
        GUARD_LOG_FILE,
        f"guard up (poll {POLL_SECONDS}s, cooldown {COOLDOWN_SECONDS}s, warp={'found' if warp_bin else 'none'})",
    )
    _heartbeat()
    _rescue_stuck_at_start(state, warp_bin)

    while True:
        time.sleep(POLL_SECONDS)
        try:
            _heartbeat()
            now = int(time.time())
            # "Try now" / "Try Tor" in the app: end the pause right away.
            if KICK_FILE.is_file():
                try:
                    KICK_FILE.unlink()
                except OSError:
                    pass
                if int(state.get("backoff_until", 0) or 0) > now:
                    append_log(GUARD_LOG_FILE, "the user asked to try again now")
                    state["backoff_until"] = now
            # "N chats are stopped at the free limit" fix in the app: new IP + 'continue' for them.
            if RESCUE_FILE.is_file():
                try:
                    RESCUE_FILE.unlink()
                except OSError:
                    pass
                _rescue_stuck_at_start(state, warp_bin, asked=True)
                continue
            # Switched to Tor by itself earlier and the daily reset has passed: back to WARP.
            _auto_tor_back(state, now)
            # A pause started while Tor was downloading: switch now that it's ready.
            if _auto_tor_when_ready(state, warp_bin, now):
                continue
            # Pause is over and chats are still waiting: try one fresh address by ourselves,
            # instead of waiting for the user to type and hit the limit again just to trigger us.
            _end_pause(state, warp_bin, now)
            wall, sessions = _read_new_log_bytes(state)
            if not wall:
                continue
            if _maintenance_block():
                continue
            if _note_wall(state, now):
                # WARP's addresses are used up: try Tor by itself instead of waiting (if allowed and possible).
                _auto_tor(state, warp_bin, now, sessions)
                continue
            pending = state.setdefault("pending", {})
            for sid in sessions:
                pending.setdefault(sid, now)
            _save_state(state)
            if int(state.get("failed_hops", 0) or 0) >= TOR_PREFETCH_AT:
                _prefetch_tor(f"{state['failed_hops']} new WARP addresses in a row were already used up")
            last_hop = int(state.get("last_hop", 0) or 0)
            age = now - last_hop
            # The new IP was already used up: look for the next one now, not after the normal cooldown.
            hunting = (
                int(state.get("failed_hops", 0) or 0) > 0
                and now - int(state.get("last_ok_hop", 0) or 0) <= REWALL_SECONDS
            )
            if age >= COOLDOWN_SECONDS or (hunting and age >= HUNT_GAP_SECONDS):
                if hunting and age < COOLDOWN_SECONDS:
                    append_log(GUARD_LOG_FILE, "that address was already used up — trying the next one right away")
                _rotate(state, warp_bin)
            elif _resumable(state):
                # Other tabs that were cut off by the same wall (their errors arrive while or just after we
                # switched IP). The new IP is fresh, so just send them 'continue' too, once each.
                append_log(
                    GUARD_LOG_FILE,
                    f"{len(_resumable(state))} more chat(s) hit the limit around the last IP change "
                    f"({age}s ago) — sending them 'continue'",
                )
                _dispatch_auto_resume(state)
            else:
                append_log(
                    GUARD_LOG_FILE,
                    f"wall seen but in cooldown ({age}s < {COOLDOWN_SECONDS}s) — waiting",
                )
        except Exception as exc:
            append_log(GUARD_LOG_FILE, f"guard error: {exc}")


if __name__ == "__main__":
    raise SystemExit(main())

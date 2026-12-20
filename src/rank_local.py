"""Embedded ranking server.

winhop.cfd does not exist, so the Ranking tab used to answer "Can't reach
winhop.cfd right now". This module runs the same protocol `src/rank.py` speaks
(`/join`, `/upload`, `/board`, `/me`, `/link/*`, `/handle`, `/device/remove`,
`/leave`) on 127.0.0.1 over a local SQLite file, and points `rank.py` at it by
setting `WINHOP_RANK_URL`. Joining, uploading, renaming, linking a second PC and
the leaderboard all work; the board simply has one row per PC that joined.

If you ever host a real ranking server, set `WINHOP_RANK_URL` yourself and this
server is never used.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from ouc_common import DEST_DIR, append_log

PREFIX = "/api/rank"
DB_FILE = DEST_DIR / "rank" / "local" / "rank.db"
LOG_FILE = DEST_DIR / "logs" / "rank.log"
MAX_BODY = 4 * 1024 * 1024
HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,19}$")
RESERVED = {
    "admin", "administrator", "winhop", "openhop", "system", "support", "root", "owner", "staff",
    "moderator", "mod", "team", "official", "server", "null", "undefined", "anonymous", "anon", "me",
}
CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
LINK_TTL = 300
RENAME_COOLDOWN = 7 * 24 * 3600
SYNC_EVERY = 1800

_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
  id TEXT PRIMARY KEY, handle TEXT NOT NULL, handle_lc TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'ok', created INTEGER NOT NULL, handle_at INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS tokens (
  token TEXT PRIMARY KEY, account TEXT NOT NULL, device TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY, account TEXT NOT NULL, label TEXT, last_seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS msgs (
  hash TEXT PRIMARY KEY, account TEXT NOT NULL, created INTEGER, first INTEGER, done INTEGER,
  model TEXT, tin INTEGER NOT NULL DEFAULT 0, tout INTEGER NOT NULL DEFAULT 0,
  cr INTEGER NOT NULL DEFAULT 0, cw INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS msgs_done ON msgs(done);
CREATE TABLE IF NOT EXISTS hops (
  account TEXT PRIMARY KEY, total INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS links (
  code TEXT PRIMARY KEY, account TEXT NOT NULL, expires INTEGER NOT NULL);
"""

_lock = threading.RLock()
_server: ThreadingHTTPServer | None = None
_base_url = ""


# ---------------------------------------------------------------- storage
DB_BAK = DB_FILE.with_name(DB_FILE.name + ".bak")


def _db_header_ok(path: Path) -> bool:
    try:
        if not path.is_file() or path.stat().st_size < 512:
            return False
        with open(path, "rb") as fh:
            return fh.read(16) == b"SQLite format 3\x00"
    except Exception:
        return False


def _repair_db() -> None:
    """Restore the last good copy if an unclean shutdown left rank.db zero-filled.

    Only the account row really matters for the reported bug (a member losing their signup), but a
    restored backup also brings the uploaded history back.
    """
    if _db_header_ok(DB_FILE):
        return
    if DB_FILE.exists():
        try:
            DB_FILE.replace(DB_FILE.with_name(DB_FILE.name + ".corrupt"))
            append_log(LOG_FILE, "rank.db was unreadable; kept it as rank.db.corrupt")
        except Exception as exc:
            append_log(LOG_FILE, f"couldn't move the unreadable rank.db aside: {exc}")
    for suffix in ("-wal", "-shm"):
        try:
            DB_FILE.with_name(DB_FILE.name + suffix).unlink()
        except Exception:
            pass
    if _db_header_ok(DB_BAK):
        try:
            DB_FILE.write_bytes(DB_BAK.read_bytes())
            append_log(LOG_FILE, "rank.db restored from rank.db.bak")
        except Exception as exc:
            append_log(LOG_FILE, f"couldn't restore rank.db backup: {exc}")


def _backup_db(conn: sqlite3.Connection) -> None:
    """Snapshot the local ranking DB (account + uploads) after important changes."""
    try:
        dst = sqlite3.connect(DB_BAK, timeout=15.0)
        try:
            conn.backup(dst)
            dst.commit()
        finally:
            dst.close()
    except Exception as exc:
        append_log(LOG_FILE, f"couldn't back up rank.db: {exc}")


def _db() -> sqlite3.Connection:
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    _repair_db()
    conn = sqlite3.connect(DB_FILE, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _init() -> None:
    with _lock:
        conn = _db()
        try:
            conn.executescript(_SCHEMA)
            conn.commit()
            _backup_db(conn)
        finally:
            conn.close()


def _week_start_ms() -> int:
    now = time.time()
    day = time.gmtime(now)
    monday = now - ((day.tm_wday) * 86400) - (day.tm_hour * 3600) - (day.tm_min * 60) - day.tm_sec
    return int(monday * 1000)


def _token() -> str:
    return "ohr_" + secrets.token_urlsafe(32)      # rank.py requires 47 chars starting with "ohr_"


def _new_id(n: int = 16) -> str:
    return secrets.token_hex(n // 2)


def _clean_handle(raw) -> tuple[str, str]:
    handle = str(raw or "").strip().lstrip("@")[:20]
    if not handle:
        return "", "handle_empty"
    if not HANDLE_RE.match(handle):
        return "", "handle_chars"
    if handle.lower() in RESERVED:
        return "", "handle_reserved"
    return handle, ""


def _auth(conn: sqlite3.Connection, token: str):
    if not token:
        return None
    row = conn.execute(
        "SELECT a.*, t.device AS device FROM tokens t JOIN accounts a ON a.id = t.account WHERE t.token = ?",
        (token,),
    ).fetchone()
    return row


def _account_values(conn: sqlite3.Connection, since_ms: int) -> dict[str, dict]:
    """account id -> {nocache, cache, msgs} for messages completed at/after `since_ms`."""
    out: dict[str, dict] = {}
    for r in conn.execute(
        "SELECT account, SUM(tin + tout) nc, SUM(tin + tout + cr + cw) ca, COUNT(*) n"
        " FROM msgs WHERE done >= ? GROUP BY account",
        (int(since_ms),),
    ):
        out[r["account"]] = {"nocache": int(r["nc"] or 0), "cache": int(r["ca"] or 0), "msgs": int(r["n"] or 0)}
    return out


def _community(conn: sqlite3.Connection, since_ms: int) -> dict:
    values = _account_values(conn, since_ms)
    hops = {r["account"]: int(r["total"] or 0) for r in conn.execute("SELECT account, total FROM hops")}
    models = [
        {"id": r["model"] or "unknown", "value": int(r["v"] or 0)}
        for r in conn.execute(
            "SELECT model, SUM(tin + tout) v FROM msgs WHERE done >= ? GROUP BY model ORDER BY v DESC LIMIT 3",
            (int(since_ms),),
        )
    ]
    peak = conn.execute(
        "SELECT (done / 3600000) % 24 AS h, COUNT(*) n FROM msgs WHERE done >= ? GROUP BY h ORDER BY n DESC LIMIT 1",
        (int(since_ms),),
    ).fetchone()
    rec = conn.execute(
        "SELECT m.tout AS output, a.handle AS handle FROM msgs m JOIN accounts a ON a.id = m.account"
        " WHERE m.done >= ? ORDER BY m.tout DESC LIMIT 1",
        (int(since_ms),),
    ).fetchone()
    return {
        "people": sum(1 for v in values.values() if v["msgs"]),
        "nocache": sum(v["nocache"] for v in values.values()),
        "cache": sum(v["cache"] for v in values.values()),
        "ips": sum(hops.values()),
        "msgs": sum(v["msgs"] for v in values.values()),
        "models": models,
        "peak": {"hour_utc": int(peak["h"])} if peak and peak["n"] else None,
        "record": {"output": int(rec["output"] or 0), "handle": rec["handle"] or ""} if rec and rec["output"] else None,
    }


def _ranked(conn: sqlite3.Connection, kind: str, period: str) -> tuple[list[dict], int]:
    since = _week_start_ms() if period == "week" else 0
    values = _account_values(conn, since)
    hops = {r["account"]: int(r["total"] or 0) for r in conn.execute("SELECT account, total FROM hops")}
    people = {r["id"]: r for r in conn.execute("SELECT id, handle, status FROM accounts")}
    rows = []
    for acc, v in values.items():
        if acc not in people:
            continue
        value = hops.get(acc, 0) if kind == "ips" else (v["cache"] if kind == "cache" else v["nocache"])
        if value > 0:
            rows.append({"id": acc, "handle": people[acc]["handle"], "status": people[acc]["status"], "value": value})
    rows.sort(key=lambda x: (-x["value"], x["handle"].lower()))
    for i, row in enumerate(rows, 1):
        row["rank"] = i
    return rows, len(rows)


def _board(conn: sqlite3.Connection, kind: str, period: str, token: str) -> dict:
    kind = kind if kind in ("nocache", "cache", "ips") else "nocache"
    period = period if period in ("week", "all") else "week"
    rows, total = _ranked(conn, kind, period)
    me = None
    acct = _auth(conn, token) if token else None
    if acct is not None:
        mine = next((r for r in rows if r["id"] == acct["id"]), None)
        me = {
            "handle": acct["handle"],
            "value": mine["value"] if mine else 0,
            "rank": mine["rank"] if mine else 0,
            "status": acct["status"],
        }
    return {
        "ok": True,
        "kind": kind,
        "period": period,
        "rows": [{k: r[k] for k in ("rank", "handle", "value")} for r in rows[:50]],
        "me": me,
        "total": total,
        "community": _community(conn, _week_start_ms() if period == "week" else 0),
        "community_all": _community(conn, 0),
    }


def _me(conn: sqlite3.Connection, acct) -> dict:
    since = _week_start_ms()
    hops = conn.execute("SELECT total FROM hops WHERE account = ?", (acct["id"],)).fetchone()
    total_ips = int(hops["total"] or 0) if hops else 0
    week = _account_values(conn, since).get(acct["id"], {"nocache": 0, "cache": 0, "msgs": 0})
    allv = _account_values(conn, 0).get(acct["id"], {"nocache": 0, "cache": 0, "msgs": 0})
    devices = []
    for r in conn.execute("SELECT id, label, last_seen FROM devices WHERE account = ? ORDER BY last_seen DESC", (acct["id"],)):
        devices.append({
            "id": r["id"],
            "label": r["label"] or "Windows PC",
            "this": r["id"] == acct["device"],
            "last_seen": int(r["last_seen"] or 0),
        })
    return {
        "ok": True,
        "handle": acct["handle"],
        "account": acct["id"],
        "device": acct["device"],
        "status": acct["status"],
        "handle_change_at": int(acct["handle_at"] or 0) * 1000,
        "totals": {
            "week": {"nocache": week["nocache"], "cache": week["cache"], "msgs": week["msgs"], "ips": total_ips},
            "all": {"nocache": allv["nocache"], "cache": allv["cache"], "msgs": allv["msgs"], "ips": total_ips},
        },
        "devices": devices,
    }


# ---------------------------------------------------------------- actions
def _join(conn: sqlite3.Connection, body: dict) -> dict:
    handle, err = _clean_handle(body.get("handle"))
    if err:
        return {"ok": False, "code": err, "message": "Pick a longer nickname: letters, numbers, . _ -"}
    if conn.execute("SELECT 1 FROM accounts WHERE handle_lc = ?", (handle.lower(),)).fetchone():
        return {"ok": False, "code": "handle_taken", "message": "That nickname is already taken."}
    account, device, token = _new_id(), _new_id(), _token()
    now = int(time.time() * 1000)
    conn.execute("INSERT INTO accounts (id, handle, handle_lc, created) VALUES (?, ?, ?, ?)",
                 (account, handle, handle.lower(), now // 1000))
    conn.execute("INSERT INTO devices (id, account, label, last_seen) VALUES (?, ?, ?, ?)",
                 (device, account, str(body.get("label") or "Windows PC")[:40], now))
    conn.execute("INSERT INTO tokens (token, account, device) VALUES (?, ?, ?)", (token, account, device))
    conn.commit()
    _backup_db(conn)  # save the new signup right away, not on the next launch
    return {"ok": True, "token": token, "handle": handle, "account": account, "device": device}


def _claim(conn: sqlite3.Connection, body: dict) -> dict:
    code = str(body.get("code") or "").strip().upper()[:7]
    row = conn.execute("SELECT * FROM links WHERE code = ?", (code,)).fetchone()
    if row is None or int(row["expires"]) < time.time():
        return {"ok": False, "code": "code_bad", "message": "That code is wrong or has expired."}
    acct = conn.execute("SELECT * FROM accounts WHERE id = ?", (row["account"],)).fetchone()
    if acct is None:
        return {"ok": False, "code": "code_bad", "message": "That code is wrong or has expired."}
    device, token = _new_id(), _token()
    conn.execute("INSERT INTO devices (id, account, label, last_seen) VALUES (?, ?, ?, ?)",
                 (device, acct["id"], str(body.get("label") or "Windows PC")[:40], int(time.time() * 1000)))
    conn.execute("INSERT INTO tokens (token, account, device) VALUES (?, ?, ?)", (token, acct["id"], device))
    conn.execute("DELETE FROM links WHERE code = ?", (code,))
    conn.commit()
    _backup_db(conn)
    return {"ok": True, "token": token, "handle": acct["handle"], "account": acct["id"], "device": device}


def _link_start(conn: sqlite3.Connection, acct) -> dict:
    code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
    conn.execute("DELETE FROM links WHERE expires < ?", (time.time(),))
    conn.execute("INSERT OR REPLACE INTO links (code, account, expires) VALUES (?, ?, ?)",
                 (code, acct["id"], int(time.time()) + LINK_TTL))
    conn.commit()
    return {"ok": True, "code": code, "expires_in": LINK_TTL}


def _upload(conn: sqlite3.Connection, acct, body: dict) -> dict:
    accepted = {"msgs": 0, "nocache": 0, "cache": 0, "ips": 0}
    got = body.get("msgs")
    for m in (got if isinstance(got, list) else [])[:1000]:
        if not isinstance(m, (list, tuple)) or len(m) != 9:
            continue
        h, created, first, done, model, tin, tout, cr, cw = m
        numbers = []
        for v in (created, first, done, tin, tout, cr, cw):
            try:
                numbers.append(max(0, int(v or 0)))
            except Exception:
                numbers.append(0)
        created, first, done, tin, tout, cr, cw = numbers
        h = str(h or "")[:64]
        if not h or not done:
            continue
        cur = conn.execute(
            "INSERT OR IGNORE INTO msgs (hash, account, created, first, done, model, tin, tout, cr, cw)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (h, acct["id"], created, first, done, str(model or "unknown")[:64], tin, tout, cr, cw),
        )
        if cur.rowcount:
            accepted["msgs"] += 1
            accepted["nocache"] += tin + tout
            accepted["cache"] += tin + tout + cr + cw
    try:
        hops = max(0, int(body.get("hops") or 0))
    except Exception:
        hops = 0
    row = conn.execute("SELECT total FROM hops WHERE account = ?", (acct["id"],)).fetchone()
    prev = int(row["total"] or 0) if row else 0
    if hops > prev:
        conn.execute("INSERT INTO hops (account, total) VALUES (?, ?)"
                     " ON CONFLICT(account) DO UPDATE SET total = excluded.total", (acct["id"], hops))
        accepted["ips"] = hops - prev
    conn.commit()
    mark_row = conn.execute("SELECT MAX(done) m FROM msgs WHERE account = ?", (acct["id"],)).fetchone()
    return {"ok": True, "accepted": accepted, "mark": int(mark_row["m"] or 0), "status": "ok", "next_in": SYNC_EVERY}


def _rename(conn: sqlite3.Connection, acct, body: dict) -> dict:
    now = int(time.time())
    if now < int(acct["handle_at"] or 0):
        return {"ok": False, "code": "handle_wait", "message": "You can change the nickname again in a few days.",
                "handle_change_at": int(acct["handle_at"]) * 1000}
    handle, err = _clean_handle(body.get("handle"))
    if err:
        return {"ok": False, "code": err, "message": "Pick a longer nickname: letters, numbers, . _ -"}
    row = conn.execute("SELECT id FROM accounts WHERE handle_lc = ?", (handle.lower(),)).fetchone()
    if row is not None and row["id"] != acct["id"]:
        return {"ok": False, "code": "handle_taken", "message": "That nickname is already taken."}
    conn.execute("UPDATE accounts SET handle = ?, handle_lc = ?, handle_at = ? WHERE id = ?",
                 (handle, handle.lower(), now + RENAME_COOLDOWN, acct["id"]))
    conn.commit()
    return {"ok": True, "handle": handle, "handle_change_at": (now + RENAME_COOLDOWN) * 1000}


def _remove_device(conn: sqlite3.Connection, acct, body: dict) -> dict:
    device = str(body.get("id") or "")[:32]
    row = conn.execute("SELECT id FROM devices WHERE id = ? AND account = ?", (device, acct["id"])).fetchone()
    if row is None:
        return {"ok": False, "code": "device_unknown", "message": "That PC isn't linked any more."}
    conn.execute("DELETE FROM tokens WHERE device = ?", (device,))
    conn.execute("DELETE FROM devices WHERE id = ?", (device,))
    conn.commit()
    return {"ok": True}


def _leave(conn: sqlite3.Connection, acct) -> dict:
    for table in ("tokens", "devices", "msgs", "hops"):
        conn.execute(f"DELETE FROM {table} WHERE account = ?", (acct["id"],))
    conn.execute("DELETE FROM links WHERE account = ?", (acct["id"],))
    conn.execute("DELETE FROM accounts WHERE id = ?", (acct["id"],))
    conn.commit()
    return {"ok": True}


# ---------------------------------------------------------------- HTTP
class _Handler(BaseHTTPRequestHandler):
    server_version = "winhop-rank"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args) -> None:      # keep the console clean; errors go to rank.log
        pass

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def _send(self, status: int, payload: dict) -> None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def _handle(self, method: str) -> None:
        try:
            url = urlparse(self.path)
            if not url.path.startswith(PREFIX):
                return self._send(404, {"ok": False, "code": "not_found"})
            path = url.path[len(PREFIX):] or "/"
            query = parse_qs(url.query)
            body: dict = {}
            if method == "POST":
                length = int(self.headers.get("Content-Length") or 0)
                if length > MAX_BODY:
                    return self._send(413, {"ok": False, "code": "bad_request"})
                raw = self.rfile.read(length) if length > 0 else b""
                if raw:
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                    except Exception:
                        return self._send(400, {"ok": False, "code": "bad_request"})
                    body = parsed if isinstance(parsed, dict) else {}
            header = self.headers.get("Authorization") or ""
            token = header[7:].strip() if header[:7].lower() == "bearer " else ""

            with _lock:
                conn = _db()
                try:
                    status, payload = self._route(conn, method, path, query, body, token)
                finally:
                    conn.close()
            return self._send(status, payload)
        except Exception as exc:
            append_log(LOG_FILE, f"local ranking error: {exc}")
            try:
                return self._send(500, {"ok": False, "code": "error", "message": "The ranking failed on this PC."})
            except Exception:
                return

    def _route(self, conn: sqlite3.Connection, method: str, path: str,
               query: dict, body: dict, token: str) -> tuple[int, dict]:
        if method == "POST" and path == "/join":
            return 200, _join(conn, body)
        if method == "POST" and path == "/link/claim":
            return 200, _claim(conn, body)
        if method == "GET" and path == "/board":
            kind = (query.get("kind") or ["nocache"])[0]
            period = (query.get("period") or ["week"])[0]
            return 200, _board(conn, kind, period, token)

        acct = _auth(conn, token)
        if acct is None:
            return 401, {"ok": False, "code": "auth", "message": "This PC isn't in the ranking."}

        if method == "GET" and path == "/me":
            return 200, _me(conn, acct)
        if method == "POST" and path == "/upload":
            return 200, _upload(conn, acct, body)
        if method == "POST" and path == "/link/start":
            return 200, _link_start(conn, acct)
        if method == "POST" and path == "/handle":
            return 200, _rename(conn, acct, body)
        if method == "POST" and path == "/device/remove":
            return 200, _remove_device(conn, acct, body)
        if method == "POST" and path == "/leave":
            return 200, _leave(conn, acct)
        return 404, {"ok": False, "code": "not_found"}


# ---------------------------------------------------------------- public
def start() -> str:
    """Start the loopback server (idempotent) and point rank.py at it. Returns the base URL."""
    global _server, _base_url
    with _lock:
        if _server is not None:
            return _base_url
        _init()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, name="winhop-rank-local", daemon=True).start()
        _server = httpd
        _base_url = f"http://127.0.0.1:{port}{PREFIX}"
        os.environ["WINHOP_RANK_URL"] = _base_url
        append_log(LOG_FILE, f"local ranking on {_base_url}")
        return _base_url


def base_url() -> str:
    return _base_url


def db_path() -> Path:
    return DB_FILE

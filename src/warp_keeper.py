"""Windows WARP keeper: enforces TUN mode and auto-repairs WARP connections."""

from __future__ import annotations

import os
import socket
import sys
import threading
import time

from ouc_common import (
    apply_warp_mode,
    current_warp_scope,
    ensure_warp_protocol,
    KEEPER_LOG_FILE,
    MUTEX_KEEPER,
    SERVICE_PROXY_PORT,
    acquire_mutex,
    append_log,
    ensure_dirs,
    find_warp_cli,
    get_warp_local_v6,
    is_admin,
    is_keeper_paused,
    record_warp_path,
    run_warp,
    trace_warp_path,
    warp_status,
)
from ouc_firewall import install_killswitch, is_killswitch_installed
from zen_proxy import start_proxy_server

TICK_SECONDS = 45
PROXY_WATCH_SECONDS = 3.0
# How often we check that WARP really carries the traffic (one small HTTPS request through WARP).
PATH_CHECK_SECONDS = 20
PATH_REPAIR_GAP = 120   # don't reconnect WARP more than once per 2 minutes for this
HEARTBEAT_FILE = KEEPER_LOG_FILE.parent / "heartbeat.txt"


def _heartbeat() -> None:
    """Cheap liveness signal the app checks: a running but hung keeper stops writing this."""
    try:
        HEARTBEAT_FILE.write_text(str(int(time.time())), encoding="utf-8")
    except Exception:
        pass


def _port_listening(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.8):
            return True
    except OSError:
        return False


def _proxy_responds(port: int, timeout: float = 4.0) -> bool:
    """True when the proxy answers HTTP, not merely when the port accepts a connection.

    A wedged accept loop leaves the listening socket bound, so the kernel still completes
    handshakes until the backlog fills and then drops SYNs: clients hang or get ECONNREFUSED
    while a plain connect check keeps saying the proxy is fine.
    The probe is malformed on purpose (non-numeric CONNECT port) so the handler answers
    400 locally without opening any upstream connection.
    """
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"CONNECT probe:badport HTTP/1.1\r\nHost: probe:badport\r\n\r\n")
            return sock.recv(32).startswith(b"HTTP/")
    except OSError:
        return False


def _proxy_watchdog() -> None:
    """Keep 127.0.0.1:SERVICE_PROXY_PORT served and answering.

    Rebinding only when nothing listens is not enough: a dead accept loop keeps the port
    bound forever, and binding again fails with WSAEADDRINUSE, so the outage never heals.
    Close the wedged server (same process, so this frees the port) before rebinding.
    """
    servers = []  # keep references so the servers are not garbage collected
    bind_failing = False
    missed = 0
    while True:
        try:
            if _proxy_responds(SERVICE_PROXY_PORT):
                missed = 0
            else:
                missed += 1
                if missed >= 2:
                    for srv in servers:
                        try:
                            srv.server_close()
                        except Exception:
                            pass
                    servers.clear()
                    try:
                        srv, bound_port, edge = start_proxy_server(SERVICE_PROXY_PORT)
                        servers.append(srv)
                        append_log(KEEPER_LOG_FILE, f"desktop/service proxy listening on 127.0.0.1:{bound_port} (edge={edge})")
                        bind_failing = False
                        missed = 0
                    except Exception as exc:
                        if not bind_failing:
                            append_log(KEEPER_LOG_FILE, f"service proxy bind failed on port {SERVICE_PROXY_PORT}: {exc} (retrying)")
                            bind_failing = True
        except Exception:
            pass
        time.sleep(PROXY_WATCH_SECONDS)


def _desktop_brand_loop() -> None:
    """Keep OpenCode Desktop's start screen in line with the winhop.cfd setting (only while it's closed)."""
    time.sleep(20)
    last = ""
    while True:
        try:
            import desktop_brand
            res = desktop_brand.sync()
            if res not in ("ok", "skip") and res != last:
                append_log(KEEPER_LOG_FILE, f"desktop wordmark: {res}")
            last = res
        except Exception as exc:
            append_log(KEEPER_LOG_FILE, f"desktop wordmark error: {exc}")
        time.sleep(120)


def _extras_helper() -> None:
    """Local helper for winhop's extras inside OpenCode Desktop (voice typing, site icons). 127.0.0.1 only."""
    try:
        import opencode_extras
        opencode_extras.serve_forever()
    except Exception as exc:
        append_log(KEEPER_LOG_FILE, f"extras helper error: {exc}")


def _egress_mode() -> str:
    try:
        from proxy_chain import get_egress_config
        return get_egress_config().get("mode", "warp")
    except Exception:
        return "warp"


def _repair_leaking_warp(warp_bin: str) -> bool:
    """WARP says Connected but sends traffic out with the real IP: reconnect, then reset the tunnel."""
    steps = (
        ("reconnecting WARP", [["disconnect"], ["connect"]]),
        ("resetting the WARP tunnel", [["disconnect"], ["tunnel", "endpoint", "reset"],
                                       ["tunnel", "rotate-keys"], ["connect"]]),
    )
    for label, cmds in steps:
        append_log(KEEPER_LOG_FILE, f"WARP leak repair: {label}")
        for cmd in cmds:
            run_warp(cmd, warp_bin=warp_bin)
            if cmd == ["disconnect"]:
                time.sleep(1.0)
        if current_warp_scope() == "isolated":
            apply_warp_mode("isolated", warp_bin=warp_bin)
        for _ in range(10):
            time.sleep(1.5)
            connected, _, _ = warp_status(warp_bin)
            if not connected:
                continue
            info = trace_warp_path(timeout=6.0)
            if info:
                record_warp_path(info)
            if info.get("warp") in ("on", "plus"):
                append_log(KEEPER_LOG_FILE, "WARP leak repair: fixed, traffic goes through WARP again")
                return True
            if info.get("warp") == "off":
                break   # connected but still leaking: next step
    append_log(
        KEEPER_LOG_FILE,
        "WARP leak repair: still not fixed. OpenCode is blocked instead of using your own IP. "
        "Try 'Repair WARP' or restart Cloudflare WARP.",
    )
    return False


def _warp_path_watch(warp_bin: str) -> None:
    """Catch WARP's silent failures: traffic leaving outside the tunnel, and a 'Connected'
    daemon whose local proxy answers nothing (502/reset/timeout) while clients depend on it."""
    time.sleep(10)
    leaks = 0
    silent = 0
    last_repair = 0.0
    reported = False
    while True:
        try:
            if _egress_mode() in ("warp", "clean") and not is_keeper_paused():
                connected, _, _ = warp_status(warp_bin)
                info = trace_warp_path(timeout=6.0) if connected else {}
                if info:
                    record_warp_path(info)
                    silent = 0
                elif connected:
                    silent += 1

                if info.get("warp") == "off":
                    leaks += 1
                elif info.get("warp") in ("on", "plus"):
                    leaks = 0
                elif not connected:
                    leaks = 0
                    silent = 0

                if connected and (leaks >= 2 or silent >= 3):
                    if not reported:
                        reported = True
                        if leaks >= 2:
                            append_log(
                                KEEPER_LOG_FILE,
                                "WARP says Connected, but traffic is leaving with your own IP (warp=off). "
                                "Blocking OpenCode traffic and repairing WARP.",
                            )
                        else:
                            append_log(
                                KEEPER_LOG_FILE,
                                "WARP says Connected, but its proxy answered nothing (502/timeout). "
                                "Repairing WARP so OpenCode keeps a working tunnel.",
                            )
                    if time.time() - last_repair >= PATH_REPAIR_GAP and not is_keeper_paused():
                        last_repair = time.time()
                        if _repair_leaking_warp(warp_bin):
                            leaks = 0
                            silent = 0
                            reported = False
                elif reported:
                    append_log(KEEPER_LOG_FILE, "traffic goes through WARP again")
                    reported = False
        except Exception as exc:
            append_log(KEEPER_LOG_FILE, f"WARP path check error: {exc}")
        time.sleep(PATH_CHECK_SECONDS)


def ensure_connected(warp_bin: str | None = None) -> bool:
    """Verify WARP connection based on active scope (isolated proxy or full TUN)."""
    if not warp_bin:
        warp_bin = find_warp_cli()
    if not warp_bin:
        return False

    scope = current_warp_scope()

    connected, mode, raw = warp_status(warp_bin)

    # 1. If already connected, DO NOT TOUCH IT!
    # Re-setting protocol, ports or endpoints tears down the adapter and drops active sockets (causing ECONNRESET).
    if connected:
        return True

    raw_lower = (raw or "").lower()

    # 2. If WARP is currently establishing handshake (Connecting / Reconnecting),
    # give it a generous grace window (up to 8s) rather than declaring it dead.
    if "connecting" in raw_lower:
        for _ in range(8):
            time.sleep(1.0)
            connected, mode, raw = warp_status(warp_bin)
            if connected:
                return True
            if "connecting" not in (raw or "").lower():
                break

    # 3. Disconnected state: apply configuration once and connect
    if scope == "isolated":
        if not mode or "proxy" not in mode.lower():
            apply_warp_mode("isolated", warp_bin=warp_bin)
        else:
            # proxy mode refuses to connect on WireGuard ("Proxy mode only supports MASQUE")
            ensure_warp_protocol("masque", warp_bin=warp_bin)

        run_warp(["connect"], warp_bin=warp_bin)
        for _ in range(8):
            time.sleep(1.0)
            connected, _, raw = warp_status(warp_bin)
            if connected:
                return True
            if "connecting" not in (raw or "").lower() and not connected:
                pass

        # If still not connected after grace window, rotate keys and reset endpoints (NO nuclear registration deletion!)
        append_log(KEEPER_LOG_FILE, "isolated tunnel disconnected — rotating keys & reconnecting")
        run_warp(["tunnel", "endpoint", "reset"], warp_bin=warp_bin)
        run_warp(["tunnel", "rotate-keys"], warp_bin=warp_bin)
        apply_warp_mode("isolated", warp_bin=warp_bin)
        run_warp(["connect"], warp_bin=warp_bin)

        for _ in range(8):
            time.sleep(1.0)
            connected, _, _ = warp_status(warp_bin)
            if connected:
                return True

        # Only register new if registration is explicitly missing or corrupt
        raw_check = (raw or "").lower()
        if "registration missing" in raw_check or "not registered" in raw_check:
            append_log(KEEPER_LOG_FILE, "registration missing — registering fresh WARP client")
            run_warp(["registration", "new"], warp_bin=warp_bin)
            apply_warp_mode("isolated", warp_bin=warp_bin)
            run_warp(["connect"], warp_bin=warp_bin)
            time.sleep(3)
            connected, _, _ = warp_status(warp_bin)

        return connected

    # Full System TUN mode (only when scope is explicitly set to full TUN)
    if not mode or "warp" not in mode.lower():
        run_warp(["mode", "warp"], warp_bin=warp_bin)

    run_warp(["connect"], warp_bin=warp_bin)
    for _ in range(8):
        time.sleep(1.0)
        connected, _, raw = warp_status(warp_bin)
        if connected:
            return True
        if "connecting" not in (raw or "").lower() and not connected:
            pass

    append_log(KEEPER_LOG_FILE, "TUN tunnel disconnected — rotating keys & reconnecting")
    run_warp(["tunnel", "endpoint", "reset"], warp_bin=warp_bin)
    run_warp(["tunnel", "rotate-keys"], warp_bin=warp_bin)
    run_warp(["mode", "warp"], warp_bin=warp_bin)
    run_warp(["connect"], warp_bin=warp_bin)

    for _ in range(8):
        time.sleep(1.0)
        connected, _, _ = warp_status(warp_bin)
        if connected:
            return True

    raw_check = (raw or "").lower()
    if "registration missing" in raw_check or "not registered" in raw_check:
        append_log(KEEPER_LOG_FILE, "registration missing — registering fresh TUN client")
        run_warp(["registration", "new"], warp_bin=warp_bin)
        run_warp(["mode", "warp"], warp_bin=warp_bin)
        run_warp(["connect"], warp_bin=warp_bin)
        time.sleep(4)
        connected, _, _ = warp_status(warp_bin)

    return connected


def main() -> int:
    ensure_dirs()
    mutex = acquire_mutex(MUTEX_KEEPER)
    if mutex is None:
        return 0

    warp_bin = find_warp_cli()
    append_log(KEEPER_LOG_FILE, f"keeper up (tick={TICK_SECONDS}s, warp={'found' if warp_bin else 'none'})")
    _heartbeat()

    # 1. ALWAYS keep the desktop/service proxy on port 41987 alive so OpenCode can route in all modes.
    # A watchdog (re)binds it within seconds whenever nothing is listening (e.g. the port was held by
    # another process that exited), which is what previously caused long ECONNREFUSED outages.
    threading.Thread(target=_proxy_watchdog, daemon=True).start()
    threading.Thread(target=_desktop_brand_loop, daemon=True).start()
    threading.Thread(target=_extras_helper, daemon=True).start()
    if warp_bin:
        threading.Thread(target=_warp_path_watch, args=(warp_bin,), daemon=True).start()
    for _ in range(40):
        if _port_listening(SERVICE_PROXY_PORT):
            break
        time.sleep(0.25)

    # On startup, allow network interface initialization if booting and warp is installed
    if warp_bin:
        for _ in range(6):
            rc, _ = run_warp(["status"], warp_bin=warp_bin, timeout=8.0)
            if rc == 0:
                break
            time.sleep(8)

    while True:
        try:
            _heartbeat()
            mode = "warp"
            try:
                from proxy_chain import get_egress_config
                mode = get_egress_config().get("mode", "warp")
            except Exception:
                pass

            if mode in ("warp", "clean"):
                if warp_bin and not is_keeper_paused():
                    ensure_connected(warp_bin)
                    if is_admin() and (
                        os.environ.get("OUC_FIREWALL_KILLSWITCH") == "1"
                        or is_killswitch_installed()
                    ):
                        if not is_killswitch_installed():
                            install_killswitch()
            elif mode == "tor":
                # Ensure Tor daemon is healthy if managed
                try:
                    from tor_manager import get_active_tor_target, is_portable_tor_running, start_portable_tor
                    if not get_active_tor_target() and is_portable_tor_running():
                        start_portable_tor()
                except Exception:
                    pass
        except Exception as exc:
            append_log(KEEPER_LOG_FILE, f"keeper error: {exc}")
        time.sleep(TICK_SECONDS)


if __name__ == "__main__":
    raise SystemExit(main())

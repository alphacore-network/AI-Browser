"""Milestone 2 tests: 1-IP=1-Account ledger, /24 gate, launcher re-check, memory_governor ephemeral slots, and headless probe runner."""

from __future__ import annotations

import ast
import base64
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading

from fastapi.testclient import TestClient
import pytest

from moltskin.services.core import (
    config,
    db,
    ipguard_gate,
    ipguard_probe_runner,
    ipguard_sidecar,
    launcher,
    main,
    memory_governor,
    proxy_checker,
)
from moltskin.services.core.security import create_scoped_token, get_token

REPO_ROOT = Path(__file__).resolve().parents[1]

# Valid 1x1 transparent PNG
_PNG_1X1_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"
    "+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def _auth_headers(token: str | None = None) -> dict[str, str]:
    return {"Authorization": f"Bearer {token or get_token()}"}


def _seed_profile(
    conn,
    profile_id: str,
    proxy_id: str | None = None,
    *,
    name: str | None = None,
    pinned_resident: int = 0,
) -> None:
    ts = db.now()
    conn.execute(
        "INSERT INTO profiles(id, name, status, proxy_id, pinned_resident, user_data_dir, created_at, updated_at) "
        "VALUES (?, ?, 'ready', ?, ?, ?, ?, ?)",
        (
            profile_id,
            name or profile_id,
            proxy_id,
            pinned_resident,
            str(config.PROFILES_DIR / profile_id),
            ts,
            ts,
        ),
    )


def _seed_proxy(
    conn,
    proxy_id: str,
    exit_ip: str = "",
    *,
    host: str = "48.45.79.140",
    port: int = 8080,
    refresh_url: str = "",
    auto_refresh: int = 0,
) -> None:
    ts = db.now()
    conn.execute(
        "INSERT INTO proxies(id, name, protocol, host, port, exit_ip, country, timezone, "
        "refresh_url, auto_refresh, status, created_at, updated_at) "
        "VALUES (?, ?, 'http', ?, ?, ?, 'US', 'America/New_York', ?, ?, 'ok', ?, ?)",
        (proxy_id, f"Proxy-{proxy_id}", host, port, exit_ip or None, refresh_url, auto_refresh, ts, ts),
    )


def test_m2_probe_runner_isolation_and_constants(data_dir: Path):
    """ipguard_probe_runner.py must match Go screenshot limit and never import sqlite3."""
    assert ipguard_probe_runner.MAX_SCREENSHOT_BASE64_LEN == 1398100
    src = (REPO_ROOT / "moltskin/services/core/ipguard_probe_runner.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert all(alias.name != "sqlite3" for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "sqlite3"
    assert "sqlite3.connect" not in src


def test_m2_ledger_state_machine_and_permanent_immutability(data_dir: Path):
    db.init_db()
    t0 = datetime(2026, 12, 31, 10, 0, 0, tzinfo=timezone.utc)

    # 1. Pre-target failure (target_reached == 0) returns IP to available
    leased = ipguard_gate.acquire_exit_ip_lease(
        "198.51.100.10",
        "pf_a",
        task_id="task_1",
        platform="stripe",
        ttl_sec=600,
        now_dt=t0,
    )
    assert leased["status"] == "leased"
    assert leased["target_reached"] == 0
    assert leased["lease_token"].startswith("ipl_")

    released = ipguard_gate.release_exit_ip_pre_target(
        "198.51.100.10",
        leased["lease_token"],
        now_dt=t0 + timedelta(seconds=5),
    )
    assert released["status"] == "available"
    assert released["lease_token"] == ""

    # 2. Post-target failure (target_reached == 1) transitions to quarantined, NEVER available
    leased2 = ipguard_gate.acquire_exit_ip_lease(
        "198.51.100.10",
        "pf_a",
        task_id="task_2",
        platform="shopify",
        ttl_sec=600,
        now_dt=t0 + timedelta(seconds=70),
    )
    ipguard_gate.mark_exit_ip_target_reached(
        "198.51.100.10",
        leased2["lease_token"],
        now_dt=t0 + timedelta(seconds=75),
    )
    quarantined = ipguard_gate.release_exit_ip_pre_target(
        "198.51.100.10",
        leased2["lease_token"],
        reason="risk_captcha",
        attribution_code="SHOPIFY_CHALLENGE",
        cooldown_sec=3600,
        now_dt=t0 + timedelta(seconds=80),
    )
    assert quarantined["status"] == "quarantined"
    assert quarantined["cooldown_until"] is not None
    assert quarantined["attribution_code"] == "SHOPIFY_CHALLENGE"

    with pytest.raises(ipguard_gate.IPGateError) as exc_q:
        ipguard_gate.acquire_exit_ip_lease(
            "198.51.100.10",
            "pf_b",
            now_dt=t0 + timedelta(seconds=90),
        )
    assert exc_q.value.code == "IP_QUARANTINED"

    # Manual release returns quarantined IP to available
    unblocked = ipguard_gate.release_quarantined_ip(
        "198.51.100.10",
        reason="operator_cleared",
        now_dt=t0 + timedelta(seconds=100),
    )
    assert unblocked["status"] == "available"

    # 3. Expired lease with target_reached == 1 MUST become quarantined, NEVER available
    leased3 = ipguard_gate.acquire_exit_ip_lease(
        "198.51.100.20",
        "pf_a",
        ttl_sec=30,
        now_dt=t0 + timedelta(seconds=200),
    )
    ipguard_gate.mark_exit_ip_target_reached(
        "198.51.100.20",
        leased3["lease_token"],
        now_dt=t0 + timedelta(seconds=205),
    )
    with pytest.raises(ipguard_gate.IPGateError) as exc_exp:
        ipguard_gate.acquire_exit_ip_lease(
            "198.51.100.20",
            "pf_b",
            now_dt=t0 + timedelta(seconds=240),
        )
    assert exc_exp.value.code == "IP_QUARANTINED"
    rows = ipguard_gate.list_ledger(status="quarantined", now_dt=t0 + timedelta(seconds=245))
    assert any(r["exit_ip"] == "198.51.100.20" and r["attribution_code"] == "LEASE_EXPIRED_POST_TARGET" for r in rows)

    # 4. locked_permanent is immutable across all profiles AND platforms
    locked = ipguard_gate.lock_exit_ip_permanent(
        "203.0.113.50",
        "pf_owner",
        "shopify",
        account_hint="shop_1",
        now_dt=t0 + timedelta(seconds=300),
    )
    assert locked["status"] == "locked_permanent"
    assert locked["locked_profile_id"] == "pf_owner"

    for bad_pid, bad_plat in (("pf_other", "shopify"), ("pf_other", "amazon"), ("pf_owner", "tiktok")):
        with pytest.raises(ipguard_gate.IPGateError) as exc_lock:
            ipguard_gate.lock_exit_ip_permanent(
                "203.0.113.50",
                bad_pid,
                bad_plat,
                now_dt=t0 + timedelta(seconds=310),
            )
        assert exc_lock.value.code == "IP_ALREADY_CONSUMED"
        assert exc_lock.value.status == 409

        with pytest.raises(ipguard_gate.IPGateError) as exc_lease:
            ipguard_gate.acquire_exit_ip_lease(
                "203.0.113.50",
                bad_pid,
                platform=bad_plat,
                now_dt=t0 + timedelta(seconds=310),
            )
        assert exc_lease.value.code == "IP_ALREADY_CONSUMED"

    with pytest.raises(ipguard_gate.IPGateError) as exc_rel:
        ipguard_gate.release_quarantined_ip("203.0.113.50", now_dt=t0 + timedelta(seconds=320))
    assert exc_rel.value.code == "IP_ALREADY_CONSUMED"


def test_m2_subnet24_concurrency_and_min_interval(data_dir: Path):
    db.init_db()
    t0 = datetime(2026, 12, 31, 11, 0, 0, tzinfo=timezone.utc)

    # Acquire .10 -> blocks .11 on same /24 by concurrency limit
    lease_10 = ipguard_gate.acquire_exit_ip_lease(
        "198.51.100.10",
        "pf_1",
        ttl_sec=300,
        now_dt=t0,
    )
    with pytest.raises(ipguard_gate.IPGateError) as exc_conc:
        ipguard_gate.acquire_exit_ip_lease(
            "198.51.100.11",
            "pf_2",
            ttl_sec=300,
            now_dt=t0 + timedelta(seconds=5),
        )
    assert exc_conc.value.code == "SUBNET24_CONCURRENCY_LIMIT"

    # Different /24 succeeds cleanly
    lease_diff = ipguard_gate.acquire_exit_ip_lease(
        "203.0.113.11",
        "pf_2",
        ttl_sec=300,
        now_dt=t0 + timedelta(seconds=5),
    )
    assert lease_diff["status"] == "leased"

    # Even after pre-target release on .10, min_interval_sec=60 blocks .11 within 60s
    ipguard_gate.release_exit_ip_pre_target("198.51.100.10", lease_10["lease_token"], now_dt=t0 + timedelta(seconds=10))
    with pytest.raises(ipguard_gate.IPGateError) as exc_iv:
        ipguard_gate.acquire_exit_ip_lease(
            "198.51.100.11",
            "pf_3",
            ttl_sec=300,
            now_dt=t0 + timedelta(seconds=25),
        )
    assert exc_iv.value.code == "SUBNET24_MIN_INTERVAL"

    # Past 60s cooldown, .11 succeeds
    ok_11 = ipguard_gate.acquire_exit_ip_lease(
        "198.51.100.11",
        "pf_3",
        ttl_sec=300,
        now_dt=t0 + timedelta(seconds=61),
    )
    assert ok_11["status"] == "leased"


def test_m2_launcher_gate_relaunch_and_post_auto_refresh_recheck(data_dir: Path, monkeypatch):
    db.init_db()
    with db.session() as conn:
        _seed_proxy(conn, "px_locked", "45.33.32.10")
        _seed_proxy(
            conn,
            "px_rot",
            "45.33.32.11",
            refresh_url="https://api.vendor-example.com/rotate",
            auto_refresh=1,
        )
        _seed_proxy(conn, "px_plain", "45.33.99.20")
        _seed_profile(conn, "pf_owner", "px_locked")
        _seed_profile(conn, "pf_other", "px_locked")
        _seed_profile(conn, "pf_rot", "px_rot")
        _seed_profile(conn, "pf_plain1", "px_plain")
        _seed_profile(conn, "pf_plain2", "px_plain")

    ipguard_gate.lock_exit_ip_permanent("45.33.32.10", "pf_owner", "shopify")

    from moltskin.services.core import chromium

    def _stop_after_prepare(*_args, **_kwargs):
        raise RuntimeError("STOP_AT_PREPARE")

    monkeypatch.setattr(chromium, "prepare_launch", _stop_after_prepare)

    # 1. Existing non-registration profiles with untracked exit_ip launch normally
    with pytest.raises(RuntimeError, match="STOP_AT_PREPARE"):
        launcher.launch("pf_plain1", temporary_headless=True)
    with pytest.raises(RuntimeError, match="STOP_AT_PREPARE"):
        launcher.launch("pf_plain2", temporary_headless=True)

    # 2. Normal non-registration relaunch of locked_profile_id is allowed
    with pytest.raises(RuntimeError, match="STOP_AT_PREPARE"):
        launcher.launch("pf_owner", temporary_headless=True, registration_mode=False)

    # 3. Same locked_profile_id CANNOT run a second registration on same exit_ip
    with pytest.raises(launcher.LaunchError) as exc_dup_reg:
        launcher.launch("pf_owner", temporary_headless=True, registration_mode=True)
    assert exc_dup_reg.value.code == "IP_ALREADY_CONSUMED"
    assert exc_dup_reg.value.status == 409

    # 4. Different profile CANNOT launch on locked exit_ip
    with pytest.raises(launcher.LaunchError) as exc_other:
        launcher.launch("pf_other", temporary_headless=True)
    assert exc_other.value.code == "IP_ALREADY_CONSUMED"

    # 5. Post-auto_refresh rotation into a quarantined exit_ip is caught inside BEGIN IMMEDIATE
    ipguard_gate.quarantine_exit_ip("104.16.132.55", reason="waf_blocked", cooldown_sec=3600)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(proxy_checker, "trigger_proxy_refresh", lambda url, timeout=6.0: {"ok": True})
    monkeypatch.setattr(
        proxy_checker,
        "check_and_save",
        lambda px, **kw: {
            "status": "ok",
            "exit_ip": "104.16.132.55",
            "country": "US",
            "timezone": "America/New_York",
        },
    )
    # Let prepare_launch succeed so the post-auto_refresh BEGIN IMMEDIATE gate runs!
    monkeypatch.setattr(chromium, "prepare_launch", lambda *a, **k: (["/bin/true"], "159.0.8154.113"))
    monkeypatch.setattr(chromium, "launch_environment", lambda tz, **kw: {})

    with pytest.raises(launcher.LaunchError) as exc_rot:
        launcher.launch("pf_rot", temporary_headless=True)
    assert exc_rot.value.code == "IP_QUARANTINED"
    assert exc_rot.value.status == 409

    with db.session() as conn:
        assert conn.execute("SELECT COUNT(*) FROM sessions WHERE profile_id = 'pf_rot'").fetchone()[0] == 0


def test_m2_memory_governor_ephemeral_slots_and_http_security(data_dir: Path, monkeypatch):
    db.init_db()
    memory_governor.release_ephemeral_slot("slot_cap_1")
    memory_governor.release_ephemeral_slot("slot_cap_2")

    with db.session() as conn:
        conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('max_concurrent', '2')")
        _seed_profile(conn, "pf_idle", pinned_resident=0)
        _seed_profile(conn, "pf_pinned", pinned_resident=1)
        ts_old = "2026-01-01T00:00:00+00:00"
        conn.execute(
            "INSERT INTO sessions(id, profile_id, state, started_at, browser_version) "
            "VALUES ('ss_idle', 'pf_idle', 'running', ?, '159.0.8154.113')",
            (ts_old,),
        )
        conn.execute(
            "INSERT INTO sessions(id, profile_id, state, started_at, browser_version) "
            "VALUES ('ss_pinned', 'pf_pinned', 'running', ?, '159.0.8154.113')",
            (ts_old,),
        )

    hibernated: list[str] = []

    def _fake_hibernate(pid: str, *, reason: str = "", force: bool = False):
        hibernated.append(pid)
        with db.session() as conn:
            conn.execute("UPDATE sessions SET state='stopped' WHERE profile_id=? AND state='running'", (pid,))
        return {"profile_id": pid}

    monkeypatch.setattr(memory_governor, "hibernate_profile", _fake_hibernate)

    with TestClient(main.app, base_url="http://127.0.0.1:8765") as client:
        # Re-insert running sessions after lifespan startup recovery so they stay active for capacity tests.
        with db.session() as conn:
            conn.execute("DELETE FROM sessions WHERE id IN ('ss_idle', 'ss_pinned')")
            conn.execute(
                "INSERT INTO sessions(id, profile_id, state, started_at, browser_version) "
                "VALUES ('ss_idle', 'pf_idle', 'running', ?, '159.0.8154.113')",
                (ts_old,),
            )
            conn.execute(
                "INSERT INTO sessions(id, profile_id, state, started_at, browser_version) "
                "VALUES ('ss_pinned', 'pf_pinned', 'running', ?, '159.0.8154.113')",
                (ts_old,),
            )
        master = _auth_headers()
        ro_tok = create_scoped_token("m2-ro", ["read-only"])["token"]
        bc_tok = create_scoped_token("m2-bc", ["read-only", "browser-control"])["token"]
        pf_tok = create_scoped_token("m2-pf", ["read-only", "browser-control"], profile_ids=["pf_idle"])["token"]
        adm_tok = create_scoped_token("m2-adm", ["read-only", "admin"])["token"]

        # Unauthenticated / read-only / profile-scoped cannot acquire probe slot
        assert client.post("/api/v1/ipguard/probe-slots/acquire", json={"slot_id": "slot_cap_1"}).status_code == 401
        assert client.post(
            "/api/v1/ipguard/probe-slots/acquire",
            headers=_auth_headers(ro_tok),
            json={"slot_id": "slot_cap_1"},
        ).status_code == 403
        assert client.post(
            "/api/v1/ipguard/probe-slots/acquire",
            headers=_auth_headers(pf_tok),
            json={"slot_id": "slot_cap_1"},
        ).status_code == 403

        # browser-control scoped token (like MOLTSKIN_INTERNAL_TOKEN) triggers idle eviction of pf_idle!
        r_acq = client.post(
            "/api/v1/ipguard/probe-slots/acquire",
            headers=_auth_headers(bc_tok),
            json={"slot_id": "slot_cap_1", "ttl_sec": 120},
        )
        assert r_acq.status_code == 200
        d_acq = r_acq.json()["data"]
        assert d_acq["acquired"] is True
        assert d_acq["active_ephemeral_slots"] == 1
        assert hibernated == ["pf_idle"]

        # Now pf_pinned (1) + slot_cap_1 (1) == max_concurrent (2): second slot fails with 429
        r_full = client.post(
            "/api/v1/ipguard/probe-slots/acquire",
            headers=_auth_headers(bc_tok),
            json={"slot_id": "slot_cap_2", "ttl_sec": 120},
        )
        assert r_full.status_code == 429
        assert r_full.json()["error"]["code"] == "PROBE_CAPACITY_UNAVAILABLE"

        # Ephemeral slot blocks launcher.launch MAX_CONCURRENCY as well
        from moltskin.services.core import chromium as _chr
        monkeypatch.setattr(_chr, "prepare_launch", lambda *a, **k: (["/bin/true"], "159.0.8154.113"))
        monkeypatch.setattr(_chr, "launch_environment", lambda tz, **k: {})
        with db.session() as conn:
            _seed_profile(conn, "pf_new")
        with pytest.raises(launcher.LaunchError) as exc_max:
            launcher.launch("pf_new", temporary_headless=True)
        assert exc_max.value.code == "MAX_CONCURRENCY"

        # Release slot restores pool capacity
        r_rel = client.post(
            "/api/v1/ipguard/probe-slots/release",
            headers=_auth_headers(bc_tok),
            json={"slot_id": "slot_cap_1"},
        )
        assert r_rel.status_code == 200
        assert r_rel.json()["data"]["released"] is True
        assert memory_governor.active_ephemeral_slot_count() == 0

        # Ledger API & scope enforcement (read-only GET allowed; release requires admin)
        ipguard_gate.quarantine_exit_ip("198.51.100.77", reason="waf_blocked")
        ipguard_gate.lock_exit_ip_permanent("198.51.100.88", "pf_pinned", "shopify")

        r_led = client.get("/api/v1/ipguard/ledger", headers=_auth_headers(ro_tok))
        assert r_led.status_code == 200
        ips = {item["exit_ip"]: item for item in r_led.json()["data"]["items"]}
        assert ips["198.51.100.77"]["status"] == "quarantined"
        assert ips["198.51.100.88"]["status"] == "locked_permanent"

        assert client.post(
            "/api/v1/ipguard/ledger/198.51.100.77/release",
            headers=_auth_headers(bc_tok),
            json={"reason": "test"},
        ).status_code == 403

        r_unq = client.post(
            "/api/v1/ipguard/ledger/198.51.100.77/release",
            headers=_auth_headers(adm_tok),
            json={"reason": "manual_ok"},
        )
        assert r_unq.status_code == 200
        assert r_unq.json()["data"]["status"] == "available"

        # Cannot release locked_permanent via admin API
        assert client.post(
            "/api/v1/ipguard/ledger/198.51.100.88/release",
            headers=master,
            json={"reason": "attempt"},
        ).status_code == 409

    # Sidecar env includes M2 runner & scoped internal token
    env = ipguard_sidecar.sidecar_manager._build_sidecar_env(
        {
            "ipguard_internal_token": "tok_a",
            "ipguard_worker_token": "tok_w",
            "ipguard_encryption_key": "0" * 64,
            "ipguard_fingerprint_key": "1" * 64,
        }
    )
    assert env["IPGUARD_PYTHON"]
    assert env["IPGUARD_BROWSER_HELPER"].endswith("ipguard_probe_runner.py")
    assert env["MOLTSKIN_INTERNAL_TOKEN"].startswith("msk_")
    assert env["MOLTSKIN_DATA_DIR"] == str(config.DATA_DIR)
    assert env["MOLTSKIN_PORT"].isdigit()


def test_m2_probe_runner_offline_mock_waf_and_no_runtime_enable(data_dir: Path, monkeypatch):
    """Verify headless probe runner NDJSON, shopify_browser, zero Runtime.enable, and HTTP slot sync."""
    db.init_db()
    memory_governor.release_ephemeral_slot("ipguard_run_m2_mock_1")

    class _MockWAFHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            if self.path == "/google":
                body = (
                    "<html><head><title>stripe checkout demo - Google Search</title></head>"
                    "<body><div id='fbar'><span class='Q8LRLc'>United States</span></div>"
                    "<p>Stripe Checkout Demo result</p></body></html>"
                )
                code = 200
            elif self.path == "/env":
                body = "<html><head><title>Env</title></head><body>Exit IP: 45.33.32.156</body></html>"
                code = 200
            elif self.path == "/stripe":
                body = (
                    "<html><head><title>Stripe Checkout</title></head>"
                    "<body><form><input name='cardNumber' placeholder='Card number'/>Pay $10</form></body></html>"
                )
                code = 200
            elif self.path == "/shopify":
                body = (
                    "<html><head><title>Just a moment...</title></head>"
                    "<body>Verify you are human challenges.cloudflare.com</body></html>"
                )
                code = 403
            else:
                body = "<html><head><title>OK</title></head><body>Healthy page content</body></html>"
                code = 200
            raw = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockWAFHandler)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()
    base = f"http://127.0.0.1:{server.server_port}"

    # Mock FastAPI loopback /probe-slots/* server
    slot_calls: list[str] = []

    class _SlotHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or "0")
            _ = self.rfile.read(length)
            slot_calls.append(self.path)
            payload = json.dumps({"data": {"acquired": True, "released": True}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    slot_srv = ThreadingHTTPServer(("127.0.0.1", 0), _SlotHandler)
    slot_thread = threading.Thread(target=slot_srv.serve_forever, daemon=True)
    slot_thread.start()

    cdp_methods_called: list[str] = []
    temp_dirs_seen: list[Path] = []

    import urllib.request
    from moltskin.services.core import cdp_async, chromium

    class _FakeAsyncCDPSession:
        def __init__(self, profile_dir: Path, timeout: float = 25.0, endpoint_timeout: float = 15.0):
            temp_dirs_seen.append(Path(profile_dir))
            assert (os.stat(profile_dir).st_mode & 0o777) == 0o700
            self.events: list[dict] = []
            self._current_url = ""
            self._current_status = 0
            self._current_html = ""

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def attach_page(self):
            return "sid_1", {"target_id": "t_1", "url": "about:blank"}

        async def call(self, method: str, params: dict | None = None, *, session_id: str | None = None):
            cdp_methods_called.append(method)
            assert method not in ("Runtime.enable", "Debugger.enable", "Console.enable")
            if method == "Page.navigate":
                url = str((params or {}).get("url") or "")
                self._current_url = url
                try:
                    with urllib.request.urlopen(url, timeout=3.0) as resp:
                        self._current_status = resp.status
                        self._current_html = resp.read().decode("utf-8", errors="replace")
                except urllib.error.HTTPError as exc:
                    self._current_status = exc.code
                    self._current_html = exc.read().decode("utf-8", errors="replace")
                self.events.append(
                    {
                        "method": "Network.responseReceived",
                        "params": {"type": "Document", "response": {"status": self._current_status}},
                    }
                )
                return {"frameId": "f1"}
            if method == "Page.captureScreenshot":
                return {"data": _PNG_1X1_B64}
            return {}

        async def recv_event(self, timeout: float | None = None):
            return {"method": "Page.loadEventFired", "params": {}}

        async def eval_isolated(self, session_id: str, expression: str, **_kw):
            cdp_methods_called.append("Page.createIsolatedWorld")
            import re as _re

            title_m = _re.search(r"<title>(.*?)</title>", self._current_html, _re.I | _re.S)
            title = title_m.group(1) if title_m else ""
            text = _re.sub(r"<[^>]+>", " ", self._current_html)
            return {
                "url": self._current_url,
                "title": title,
                "text": text,
                "html": self._current_html,
                "nav_status": self._current_status,
                "webdriver": False,
                "tz": "America/New_York",
                "locale": "en-US",
                "lang": "en-US",
                "form_ready": "<form" in self._current_html.lower(),
                "card_ready": "cardnumber" in self._current_html.lower(),
            }

    class _DummyProc:
        pid = 99999

        def poll(self):
            return 0

        def terminate(self):
            return None

        def wait(self, timeout=None):
            return 0

    try:
        monkeypatch.setattr(cdp_async, "AsyncCDPBrowserSession", _FakeAsyncCDPSession)
        monkeypatch.setattr(
            chromium,
            "prepare_launch",
            lambda *a, **k: (["/bin/true", "--headless"], "159.0.8154.113"),
        )
        monkeypatch.setattr(chromium, "launch_environment", lambda tz, **k: {})
        monkeypatch.setattr(ipguard_probe_runner.subprocess, "Popen", lambda *a, **k: _DummyProc())
        monkeypatch.setenv("MOLTSKIN_PORT", str(slot_srv.server_port))
        monkeypatch.setenv("MOLTSKIN_INTERNAL_TOKEN", "msk_dummy_internal")
        monkeypatch.setenv("IPGUARD_BROWSER_GROUPS", "ecommerce")
        monkeypatch.setenv(
            "IPGUARD_PROBE_BASE_URLS_JSON",
            json.dumps(
                {
                    "google_browser": f"{base}/google",
                    "iprisk_environment": f"{base}/env",
                    "stripe_checkout": f"{base}/stripe",
                    "shopify_browser": f"{base}/shopify",
                    "amazon_browser": f"{base}/ok",
                    "etsy_datadome": f"{base}/ok",
                    "apple_akamai": f"{base}/ok",
                    "walmart_human": f"{base}/ok",
                    "paypal_browser": f"{base}/ok",
                }
            ),
        )

        emitted: list[dict] = []
        ipguard_probe_runner.run_work(
            {
                "run_id": "run_m2_mock_1",
                "address": "45.33.32.156",
                "country_code": "US",
                "browser_timezone": "America/New_York",
                "browser_proxy": "http://127.0.0.1:9999",
                "business_line": "ecommerce",
            },
            emit=emitted.append,
        )

        checks_by_name = {e["check"]["name"]: e["check"] for e in emitted if "check" in e}
        artifacts_by_name = {e["artifact"]["name"]: e["artifact"] for e in emitted if "artifact" in e}

        assert checks_by_name["google_browser"]["state"] == "pass"
        assert checks_by_name["google_region"]["state"] == "pass"
        assert checks_by_name["google_region"]["country_code"] == "US"
        assert checks_by_name["iprisk_environment"]["state"] == "pass"
        assert checks_by_name["iprisk_environment"]["environment"]["exit_ip"] == "45.33.32.156"
        assert len(checks_by_name["iprisk_environment"]["environment"]["signals"]) == 6
        assert checks_by_name["stripe_checkout"]["state"] == "pass"
        assert checks_by_name["stripe_checkout"]["checkout"]["card_fields_ready"] is True
        assert checks_by_name["shopify_browser"]["state"] == "fail"
        assert checks_by_name["shopify_browser"]["challenge"] is True
        assert checks_by_name["amazon_browser"]["state"] == "pass"

        assert "google_browser" in artifacts_by_name
        assert "stripe_checkout" in artifacts_by_name
        assert "amazon_browser" in artifacts_by_name
        raw_png = base64.b64decode(artifacts_by_name["google_browser"]["png"])
        assert raw_png.startswith(b"\x89PNG\r\n\x1a\n")

        assert "Page.createIsolatedWorld" in cdp_methods_called
        assert "Runtime.enable" not in cdp_methods_called
        assert slot_calls == [
            "/api/v1/ipguard/probe-slots/acquire",
            "/api/v1/ipguard/probe-slots/release",
        ]
        # Temporary incognito profile directory cleaned up after probe finishes
        assert temp_dirs_seen and not temp_dirs_seen[0].exists()
    finally:
        server.shutdown()
        server.server_close()
        slot_srv.shutdown()
        slot_srv.server_close()

"""Milestone 3 tests: registration resource pools, dual-track SOP/DOM orchestrator, takeover, crash recovery, backup rotation, security & MCP."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socketserver
import threading
import time

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from moltskin.services.core import (
    backup,
    cdp,
    config,
    db,
    ipguard_gate,
    launcher,
    main,
    mcp_server,
    reg_orchestrator,
    reg_resources,
    secret_store,
    sms_otp,
    task_state,
)
from moltskin.services.core.security import create_scoped_token, get_token

_PNG_1X1_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"
    "+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def _auth_headers(token: str | None = None, *, agent: str = "") -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token or get_token()}"}
    if agent:
        headers["X-Moltskin-Agent"] = agent
    return headers


def _seed_proxy(conn, proxy_id: str, exit_ip: str, *, country: str = "US", tz: str = "America/New_York") -> None:
    ts = db.now()
    conn.execute(
        "INSERT INTO proxies(id, name, protocol, host, port, exit_ip, country, timezone, status, created_at, updated_at) "
        "VALUES (?, ?, 'http', '45.33.32.1', 8080, ?, ?, ?, 'ok', ?, ?)",
        (proxy_id, f"Proxy-{proxy_id}", exit_ip, country, tz, ts, ts),
    )


def _start_mock_imap_server(raw_rfc822_email: bytes) -> tuple[socketserver.ThreadingTCPServer, int]:
    class _IMAPHandler(socketserver.StreamRequestHandler):
        def handle(self):
            self.wfile.write(b"* OK Mock IMAP Ready\r\n")
            self.wfile.flush()
            while True:
                line = self.rfile.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                parts = text.split(" ", 2)
                tag = parts[0]
                cmd = parts[1].upper() if len(parts) > 1 else ""
                if cmd == "CAPABILITY":
                    self.wfile.write(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n")
                    self.wfile.write(f"{tag} OK CAPABILITY completed\r\n".encode("utf-8"))
                elif cmd == "LOGIN":
                    self.wfile.write(f"{tag} OK LOGIN completed\r\n".encode("utf-8"))
                elif cmd == "SELECT" or cmd == "EXAMINE":
                    self.wfile.write(b"* 1 EXISTS\r\n* 1 RECENT\r\n")
                    self.wfile.write(f"{tag} OK [READ-ONLY] SELECT completed\r\n".encode("utf-8"))
                elif cmd == "SEARCH":
                    self.wfile.write(b"* SEARCH 1\r\n")
                    self.wfile.write(f"{tag} OK SEARCH completed\r\n".encode("utf-8"))
                elif cmd == "FETCH":
                    hdr = f"* 1 FETCH (RFC822 {{{len(raw_rfc822_email)}}}\r\n".encode("utf-8")
                    self.wfile.write(hdr + raw_rfc822_email + b")\r\n")
                    self.wfile.write(f"{tag} OK FETCH completed\r\n".encode("utf-8"))
                elif cmd == "LOGOUT":
                    self.wfile.write(b"* BYE Mock IMAP logging out\r\n")
                    self.wfile.write(f"{tag} OK LOGOUT completed\r\n".encode("utf-8"))
                    self.wfile.flush()
                    break
                else:
                    self.wfile.write(f"{tag} OK {cmd} completed\r\n".encode("utf-8"))
                self.wfile.flush()

    class _ReusableTCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True

    srv = _ReusableTCPServer(("127.0.0.1", 0), _IMAPHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, port


def test_m3_email_imap_sms_providers_and_personas(data_dir: Path):
    db.init_db()

    raw_msg = (
        b"From: security@shopify.com\r\n"
        b"To: alice@example.com\r\n"
        b"Subject: Shopify Verification Code\r\n"
        b"Date: Thu, 31 Dec 2026 10:00:00 +0000\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        b"Your Shopify verification code is 739104. It expires in 10 minutes.\r\n"
    )
    imap_srv, imap_port = _start_mock_imap_server(raw_msg)

    class _ModemHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_GET(self):
            payload = json.dumps({"messages": [{"body": "Your verification code is 884219", "sender": "Auth"}]}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    modem_srv = ThreadingHTTPServer(("127.0.0.1", 0), _ModemHandler)
    threading.Thread(target=modem_srv.serve_forever, daemon=True).start()

    try:
        # 1. Batch import email with plaintext secret -> encrypted at rest -> IMAP OTP extraction
        imp_email = reg_resources.import_emails(
            items=[
                {
                    "email": "alice@example.com",
                    "password": "imap_secret_password",
                    "provider": "imap",
                    "imap_host": "127.0.0.1",
                    "imap_port": imap_port,
                    "imap_use_ssl": False,
                },
                {
                    "email": "bob@outlook.com",
                    "provider": "microsoft_graph",
                    "oauth_client_id": "11111111-1111-1111-1111-111111111111",
                    "oauth_refresh_token": "M.C521_BAY.0.U.MockRefreshToken0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                },
            ]
        )
        assert imp_email["imported"] == 2
        listed_emails = reg_resources.list_emails()
        by_addr = {e["email"]: e for e in listed_emails}
        assert by_addr["alice@example.com"]["has_password"] is True
        assert by_addr["bob@outlook.com"]["has_oauth"] is True
        assert "password" not in by_addr["alice@example.com"]
        assert "oauth_enc" not in by_addr["bob@outlook.com"]

        otp = reg_resources.fetch_email_otp(
            by_addr["alice@example.com"]["id"],
            domain_hints=("shopify",),
            expected_len=6,
            timeout_sec=5.0,
            poll_interval=0.2,
        )
        assert otp["code"] == "739104"

        # 2. SMS Webhook + ModemPoolHttpProvider + custom plugin provider
        imp_phones = reg_resources.import_phones(
            items=[
                {"phone": "+14155550101", "country_code": "US", "provider_type": "webhook"},
                {
                    "phone": "+14155550102",
                    "country_code": "US",
                    "provider_type": "custom_api",
                    "provider_ref": f"http://127.0.0.1:{modem_srv.server_port}/sms",
                },
                {"phone": "+14155550103", "country_code": "US", "provider_type": "plugin"},
            ]
        )
        assert imp_phones["imported"] == 3
        phones_by_num = {p["phone"]: p for p in reg_resources.list_phones()}

        sms_otp.record_sms_message(phone="+14155550101", sender="Verify", body="Your verification code is 551209", source="webhook")
        s1 = reg_resources.fetch_sms_otp(phones_by_num["+14155550101"]["id"], expected_len=6, timeout_sec=3.0)
        assert s1["code"] == "551209"

        s2 = reg_resources.fetch_sms_otp(phones_by_num["+14155550102"]["id"], expected_len=6, timeout_sec=3.0)
        assert s2["code"] == "884219"

        class _CustomPluginProvider(reg_resources.BaseSmsOtpProvider):
            def fetch_otp(self, phone, *, provider_ref="", domain_hints=(), expected_len=6, max_age_sec=900):
                return {"code": "909090", "sender": "PluginSIM", "score": 100}

        reg_resources.register_sms_provider("plugin", _CustomPluginProvider())
        s3 = reg_resources.fetch_sms_otp(phones_by_num["+14155550103"]["id"], expected_len=6, timeout_sec=3.0)
        assert s3["code"] == "909090"

        # 3. Geo-consistent persona generation
        jp = reg_resources.generate_persona("JP")
        assert jp["country_code"] == "JP"
        assert jp["locale"].startswith("ja")
        assert jp["timezone"] == "Asia/Tokyo"
        assert len(jp["password_suggestion"]) >= 12
    finally:
        imap_srv.shutdown()
        imap_srv.server_close()
        modem_srv.shutdown()
        modem_srv.server_close()


def test_m3_orchestrator_dual_track_and_takeover_flows(data_dir: Path, monkeypatch):
    db.init_db()
    with db.session() as conn:
        _seed_proxy(conn, "px_reg_1", "45.33.32.10")
        _seed_proxy(conn, "px_reg_2", "45.33.99.20")

    reg_resources.import_emails(
        items=[
            {"email": "reg1@example.com", "password": "pw1", "provider": "imap", "imap_host": "127.0.0.1", "imap_port": 143},
            {"email": "reg2@example.com", "password": "pw2", "provider": "imap", "imap_host": "127.0.0.1", "imap_port": 143},
        ]
    )
    reg_resources.import_phones(
        items=[
            {"phone": "+14155550201", "country_code": "US", "provider_type": "webhook"},
            {"phone": "+14155550202", "country_code": "US", "provider_type": "webhook"},
        ]
    )
    sms_otp.record_sms_message(phone="+14155550201", sender="Shop", body="Verification code is 612345")
    sms_otp.record_sms_message(phone="+14155550202", sender="Shop", body="Verification code is 612345")

    monkeypatch.setattr(
        reg_resources,
        "fetch_email_otp",
        lambda email_id, **kw: {"ok": True, "code": "445566", "provider": "imap"},
    )
    monkeypatch.setattr(launcher, "launch", lambda pid, **kw: {"session_id": f"ss_{pid}", "state": "running"})
    monkeypatch.setattr(launcher, "stop", lambda pid, **kw: {"stopped": True})

    # Track browser DOM state per profile_dir
    page_state: dict[str, dict] = {}
    clicked_selectors: list[str] = []

    def _fake_navigate(pdir, url, **_kw):
        st = page_state.setdefault(str(pdir), {"step": "init", "url": url, "challenge": False})
        st["url"] = url
        st["challenge"] = "challenge" in url
        return {"url": url}

    def _fake_snapshot(pdir, **_kw):
        st = page_state.get(str(pdir), {"url": "about:blank", "challenge": False})
        if st.get("challenge"):
            return {
                "url": st["url"],
                "title": "Security Check",
                "text": "Just a moment... Verify you are human challenges.cloudflare.com",
                "elements": [{"tag": "div", "id": "cf-turnstile", "name": "", "text": ""}],
            }
        if st.get("done"):
            return {
                "url": "https://target.example.com/welcome",
                "title": "Welcome",
                "text": "Account created successfully",
                "elements": [],
            }
        return {
            "url": st["url"],
            "title": "Sign up",
            "text": "Create account",
            "elements": [
                {"ref": "@e1", "tag": "input", "type": "email", "name": "email", "placeholder": "Email"},
                {"ref": "@e2", "tag": "input", "type": "password", "name": "password", "placeholder": "Password"},
                {"ref": "@e3", "tag": "button", "type": "submit", "text": "Create Account"},
            ],
        }

    def _fake_fill(pdir, selector, value, **_kw):
        # Simulate Track 1 CSS selector miss forcing Track 2 semantic DOM fallback `@e1`/`@e2`
        if selector.startswith("input"):
            raise RuntimeError("ELEMENT_NOT_FOUND")
        clicked_selectors.append(f"fill:{selector}")
        return {"filled": True}

    def _fake_click(pdir, selector, **_kw):
        if selector.startswith("button"):
            raise RuntimeError("ELEMENT_NOT_FOUND")
        clicked_selectors.append(f"click:{selector}")
        st = page_state.setdefault(str(pdir), {})
        st["done"] = True
        return {"clicked": True}

    monkeypatch.setattr(cdp, "navigate", _fake_navigate)
    monkeypatch.setattr(cdp, "snapshot", _fake_snapshot)
    monkeypatch.setattr(cdp, "fill", _fake_fill)
    monkeypatch.setattr(cdp, "click", _fake_click)
    monkeypatch.setattr(cdp, "screenshot", lambda pdir, **_kw: {"data": _PNG_1X1_B64})

    reg_orchestrator.upsert_template(
        {
            "key": "mock_sop_v1",
            "platform": "shopify",
            "vertical": "ecommerce",
            "label": "Mock SOP",
            "start_url": "https://target.example.com/signup",
            "steps": [
                {"action": "navigate", "url": "{start_url}"},
                {"action": "type_human", "selector": "input.missing_css", "value": "{email}", "intent": "email"},
                {"action": "type_human", "selector": "input.missing_pw", "value": "{password}", "intent": "password"},
                {"action": "fetch_email_otp"},
                {"action": "fetch_sms_otp"},
                {"action": "click_human", "selector": "button.missing_submit", "intent": "create account submit"},
                {"action": "assert_success", "url_contains": "welcome", "text_contains": "account created"},
            ],
        }
    )

    # 1. Dual-track happy path -> Track 2 DOM fallback -> vault_items + profiles + locked_permanent writeback
    t_ok = reg_orchestrator.create_and_start_task(
        name="Mock Happy Task",
        platform="shopify",
        template_key="mock_sop_v1",
        target_count=1,
        max_concurrency=1,
        options={"proxy_ids": ["px_reg_1"], "require_email": True, "require_phone": True},
        start_async=False,
    )
    assert t_ok["status"] == "completed"
    assert t_ok["succeeded_count"] == 1

    detail = reg_orchestrator.get_task(t_ok["id"])
    assert detail is not None
    att = detail["attempts"][0]
    assert att["status"] == "completed"
    assert att["track_used"] == "side_agent_dom"
    assert att["attribution_code"] == "SUCCESS"
    pid = att["profile_id"]

    with db.session() as conn:
        prof = conn.execute("SELECT * FROM profiles WHERE id=?", (pid,)).fetchone()
        assert prof["status"] == "ready"
        assert prof["bound_exit_ip"] == "45.33.32.10"
        assert prof["account_username"] == "reg1@example.com"
        assert secret_store.is_encrypted(prof["account_password"])

        vrow = conn.execute("SELECT * FROM vault_items WHERE profile_id=?", (pid,)).fetchone()
        assert vrow is not None
        assert vrow["platform"] == "shopify"
        assert secret_store.is_encrypted(vrow["password_enc"])

        led = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip='45.33.32.10'").fetchone()
        assert led["status"] == "locked_permanent"
        assert led["locked_profile_id"] == pid

        em = conn.execute("SELECT status, bound_profile_id FROM reg_emails WHERE email='reg1@example.com'").fetchone()
        assert em["status"] == "consumed"
        assert em["bound_profile_id"] == pid

    # 2. Challenge detection -> pause into awaiting_takeover (NEVER click challenge) -> resume completes
    clicked_selectors.clear()
    reg_orchestrator.upsert_template(
        {
            "key": "mock_challenge_v1",
            "platform": "shopify",
            "vertical": "ecommerce",
            "label": "Mock Challenge SOP",
            "start_url": "https://target.example.com/challenge",
            "steps": [
                {"action": "navigate", "url": "{start_url}"},
                {"action": "check_challenge"},
                {"action": "assert_success", "url_contains": "welcome", "text_contains": "account created"},
            ],
        }
    )
    t_tk = reg_orchestrator.create_and_start_task(
        name="Takeover Resume Task",
        platform="shopify",
        template_key="mock_challenge_v1",
        target_count=1,
        max_concurrency=1,
        takeover_timeout_sec=30,
        options={"proxy_ids": ["px_reg_2"]},
        start_async=True,
    )

    pending_tk = None
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        tks = reg_orchestrator.list_takeovers(status="pending")
        if tks:
            pending_tk = tks[0]
            break
        time.sleep(0.05)

    assert pending_tk is not None
    assert pending_tk["challenge_kind"] == "turnstile"
    assert Path(pending_tk["screenshot_path"]).is_file()
    # Strictly zero clicks on challenge elements while paused
    assert clicked_selectors == []

    # Operator clears challenge in Live View and clicks Resume
    pdir_tk = str((config.PROFILES_DIR / pending_tk["profile_id"]).resolve())
    page_state[pdir_tk]["challenge"] = False
    page_state[pdir_tk]["done"] = True
    resumed = reg_orchestrator.resolve_takeover(pending_tk["id"], "resume", note="Human solved Turnstile")
    assert resumed["status"] == "resumed"

    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        cur = reg_orchestrator.get_task(t_tk["id"])
        if cur and cur["status"] in ("completed", "failed", "cancelled"):
            break
        time.sleep(0.05)
    final_tk = reg_orchestrator.get_task(t_tk["id"])
    assert final_tk is not None and final_tk["status"] == "completed"


def test_m3_takeover_abandon_quarantine_and_pre_target_release(data_dir: Path, monkeypatch):
    db.init_db()
    with db.session() as conn:
        _seed_proxy(conn, "px_ab_1", "45.33.10.10")
        _seed_proxy(conn, "px_ab_2", "45.33.20.20")

    monkeypatch.setattr(launcher, "launch", lambda pid, **kw: {"session_id": f"ss_{pid}", "state": "running"})
    monkeypatch.setattr(launcher, "stop", lambda pid, **kw: {"stopped": True})
    monkeypatch.setattr(
        cdp,
        "navigate",
        lambda pdir, url, **_kw: {"url": url},
    )
    monkeypatch.setattr(
        cdp,
        "snapshot",
        lambda pdir, **_kw: {
            "url": "https://target.example.com/challenge",
            "title": "Blocked",
            "text": "Verify you are human challenges.cloudflare.com",
            "elements": [],
        },
    )
    monkeypatch.setattr(cdp, "screenshot", lambda pdir, **_kw: {"data": _PNG_1X1_B64})

    reg_orchestrator.upsert_template(
        {
            "key": "mock_ab_v1",
            "platform": "claude",
            "vertical": "ai",
            "label": "Abandon Test",
            "start_url": "https://target.example.com/challenge",
            "steps": [
                {"action": "navigate", "url": "{start_url}"},
                {"action": "check_challenge"},
            ],
        }
    )

    t_ab = reg_orchestrator.create_and_start_task(
        name="Abandon Task",
        platform="claude",
        template_key="mock_ab_v1",
        target_count=1,
        max_concurrency=1,
        auto_retry_clean_ip=True,
        takeover_timeout_sec=30,
        options={"proxy_ids": ["px_ab_1", "px_ab_2"]},
        start_async=True,
    )

    seen_takeovers = 0
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        tks = reg_orchestrator.list_takeovers(status="pending")
        if tks:
            seen_takeovers += 1
            reg_orchestrator.resolve_takeover(tks[0]["id"], "abandon", note="Too risky")
            if seen_takeovers >= 2:
                break
        cur = reg_orchestrator.get_task(t_ab["id"])
        if cur and cur["status"] in ("failed", "completed", "cancelled"):
            break
        time.sleep(0.05)

    # Cancel so retry loop finishes promptly if still running
    try:
        reg_orchestrator.cancel_task(t_ab["id"])
    except ValueError:
        pass
    time.sleep(0.2)

    led_rows = {r["exit_ip"]: r for r in ipguard_gate.list_ledger()}
    assert led_rows["45.33.10.10"]["status"] == "quarantined"

    # Pre-target failure (launch raises before target_reached) releases IP back to available
    with db.session() as conn:
        _seed_proxy(conn, "px_pre", "45.33.30.30")
    reg_resources.import_emails(items=[{"email": "pre@example.com", "password": "pw", "provider": "imap", "imap_host": "127.0.0.1"}])
    monkeypatch.setattr(launcher, "launch", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("LOCAL_PORT_BIND_FAIL")))

    t_pre = reg_orchestrator.create_and_start_task(
        name="PreTarget Fail Task",
        platform="claude",
        template_key="mock_ab_v1",
        target_count=1,
        max_concurrency=1,
        auto_retry_clean_ip=False,
        options={"proxy_ids": ["px_pre"], "require_email": True},
        start_async=False,
    )
    assert t_pre["status"] == "failed"
    led_pre = {r["exit_ip"]: r for r in ipguard_gate.list_ledger()}
    assert led_pre["45.33.30.30"]["status"] == "available"
    assert reg_resources.list_emails(status="available")[0]["email"] == "pre@example.com"


def test_m3_crash_recovery_and_backup_key_rotation(data_dir: Path):
    db.init_db()
    now = db.now()

    # Create orphan draft dirs under PROFILES_DIR
    d1 = config.PROFILES_DIR / "pf_crash_post"
    d2 = config.PROFILES_DIR / "pf_crash_pre"
    d1.mkdir(parents=True, exist_ok=True)
    d2.mkdir(parents=True, exist_ok=True)

    with db.session() as conn:
        conn.execute(
            "INSERT INTO profiles(id, name, status, user_data_dir, created_at, updated_at) VALUES (?, 'Draft1', 'draft', ?, ?, ?)",
            ("pf_crash_post", str(d1), now, now),
        )
        conn.execute(
            "INSERT INTO profiles(id, name, status, user_data_dir, created_at, updated_at) VALUES (?, 'Draft2', 'draft', ?, ?, ?)",
            ("pf_crash_pre", str(d2), now, now),
        )
        conn.execute(
            "INSERT INTO reg_emails(id, email, password_enc, provider, status, bound_profile_id, created_at, updated_at) "
            "VALUES ('rem_c1', 'c1@example.com', ?, 'imap', 'leased', 'pf_crash_pre', ?, ?)",
            (secret_store.encrypt("pw_c1"), now, now),
        )
        conn.execute(
            "INSERT INTO reg_phones(id, phone, phone_norm, status, bound_profile_id, created_at, updated_at) "
            "VALUES ('rph_c1', '+14155550999', '14155550999', 'leased', 'pf_crash_pre', ?, ?)",
            (now, now),
        )
        conn.execute(
            "INSERT INTO reg_tasks(id, name, platform, template_key, status, created_at, updated_at) "
            "VALUES ('rtask_crash', 'Crashed', 'shopify', 'generic_custom', 'running', ?, ?)",
            (now, now),
        )
        conn.execute(
            "INSERT INTO reg_attempts(id, task_id, profile_id, exit_ip, email_id, phone_id, target_reached, status, created_at, updated_at) "
            "VALUES ('ratt_post', 'rtask_crash', 'pf_crash_post', '45.33.40.1', NULL, NULL, 1, 'running', ?, ?)",
            (now, now),
        )
        conn.execute(
            "INSERT INTO reg_attempts(id, task_id, profile_id, exit_ip, email_id, phone_id, target_reached, status, created_at, updated_at) "
            "VALUES ('ratt_pre', 'rtask_crash', 'pf_crash_pre', '45.33.40.2', 'rem_c1', 'rph_c1', 0, 'preflight', ?, ?)",
            (now, now),
        )
        conn.execute(
            "INSERT INTO ip_registry_ledger(exit_ip, subnet24, status, lease_token, lease_profile_id, lease_task_id, lease_expires_at, target_reached, updated_at) "
            "VALUES ('45.33.40.1', '45.33.40.0/24', 'leased', 'tok1', 'pf_crash_post', 'rtask_crash', '2099-01-01T00:00:00Z', 1, ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO ip_registry_ledger(exit_ip, subnet24, status, lease_token, lease_profile_id, lease_task_id, lease_expires_at, target_reached, updated_at) "
            "VALUES ('45.33.40.2', '45.33.40.0/24', 'leased', 'tok2', 'pf_crash_pre', 'rtask_crash', '2099-01-01T00:00:00Z', 0, ?)",
            (now,),
        )
        conn.execute(
            "INSERT INTO reg_takeovers(id, attempt_id, task_id, profile_id, platform, status, expires_at, created_at) "
            "VALUES ('rtk_crash', 'ratt_post', 'rtask_crash', 'pf_crash_post', 'shopify', 'pending', '2099-01-01T00:00:00Z', ?)",
            (now,),
        )

    task_state.recover_interrupted()

    with db.session() as conn:
        t = conn.execute("SELECT status, failed_count FROM reg_tasks WHERE id='rtask_crash'").fetchone()
        assert t["status"] == "failed"
        assert t["failed_count"] == 2
        att_post = conn.execute("SELECT status, attribution_code FROM reg_attempts WHERE id='ratt_post'").fetchone()
        assert att_post["status"] == "failed"
        assert att_post["attribution_code"] == "CRASH_INTERRUPTED"
        led_post = conn.execute("SELECT status, attribution_code FROM ip_registry_ledger WHERE exit_ip='45.33.40.1'").fetchone()
        assert led_post["status"] == "quarantined"
        assert led_post["attribution_code"] == "CRASH_INTERRUPTED"
        led_pre = conn.execute("SELECT status FROM ip_registry_ledger WHERE exit_ip='45.33.40.2'").fetchone()
        assert led_pre["status"] == "available"
        assert conn.execute("SELECT status FROM reg_emails WHERE id='rem_c1'").fetchone()["status"] == "available"
        assert conn.execute("SELECT status FROM reg_phones WHERE id='rph_c1'").fetchone()["status"] == "available"
        assert conn.execute("SELECT status FROM reg_takeovers WHERE id='rtk_crash'").fetchone()["status"] == "timeout"
        assert conn.execute("SELECT COUNT(*) FROM profiles WHERE id IN ('pf_crash_post', 'pf_crash_pre')").fetchone()[0] == 0
    assert not d1.exists() and not d2.exists()

    # Backup secret key rotation migrates reg_emails.password_enc & oauth_enc
    k1 = Fernet.generate_key()
    k2 = Fernet.generate_key()
    pw_k1 = secret_store.encrypt("imap_pw_k1", key=k1)
    oa_k1 = secret_store.encrypt('{"refresh_token":"tok_k1"}', key=k1)
    with db.session() as conn:
        conn.execute("DELETE FROM reg_emails WHERE id='rem_c1'")
        conn.execute(
            "INSERT INTO reg_emails(id, email, password_enc, oauth_enc, provider, status, created_at, updated_at) "
            "VALUES ('rem_rot', 'rot@example.com', ?, ?, 'microsoft_graph', 'available', ?, ?)",
            (pw_k1, oa_k1, now, now),
        )
        backup._migrate_all_secrets(conn, k1, target_key=k2)
        row = conn.execute("SELECT password_enc, oauth_enc FROM reg_emails WHERE id='rem_rot'").fetchone()
        assert secret_store.decrypt(row["password_enc"], key=k2) == "imap_pw_k1"
        assert secret_store.decrypt(row["oauth_enc"], key=k2) == '{"refresh_token":"tok_k1"}'


def test_m3_router_acl_filtering_and_mcp_tools(data_dir: Path, monkeypatch):
    db.init_db()
    now = db.now()
    with db.session() as conn:
        conn.execute(
            "INSERT INTO profiles(id, name, status, user_data_dir, created_at, updated_at) VALUES ('pf_m3_ok', 'OK', 'ready', ?, ?, ?)",
            (str(config.PROFILES_DIR / "pf_m3_ok"), now, now),
        )
        conn.execute(
            "INSERT INTO profiles(id, name, status, user_data_dir, created_at, updated_at) VALUES ('pf_m3_deny', 'Deny', 'ready', ?, ?, ?)",
            (str(config.PROFILES_DIR / "pf_m3_deny"), now, now),
        )
    reg_resources.import_emails(items=[{"email": "sec@example.com", "password": "CANARY_REG_EMAIL_PW", "provider": "imap", "imap_host": "127.0.0.1"}])
    with TestClient(main.app, base_url="http://127.0.0.1:8765") as client:
        # Seed active task/attempt/takeover rows after lifespan startup recovery.
        with db.session() as conn:
            conn.execute(
                "INSERT INTO reg_tasks(id, name, platform, template_key, status, created_at, updated_at) "
                "VALUES ('rtask_acl', 'ACL', 'shopify', 'generic_custom', 'running', ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO reg_attempts(id, task_id, profile_id, status, created_at, updated_at) "
                "VALUES ('ratt_ok', 'rtask_acl', 'pf_m3_ok', 'running', ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO reg_attempts(id, task_id, profile_id, status, created_at, updated_at) "
                "VALUES ('ratt_deny', 'rtask_acl', 'pf_m3_deny', 'running', ?, ?)",
                (now, now),
            )
            conn.execute(
                "INSERT INTO reg_takeovers(id, attempt_id, task_id, profile_id, platform, status, expires_at, created_at) "
                "VALUES ('rtk_ok', 'ratt_ok', 'rtask_acl', 'pf_m3_ok', 'shopify', 'pending', '2099-01-01T00:00:00Z', ?)",
                (now,),
            )
            conn.execute(
                "INSERT INTO reg_takeovers(id, attempt_id, task_id, profile_id, platform, status, expires_at, created_at) "
                "VALUES ('rtk_deny', 'ratt_deny', 'rtask_acl', 'pf_m3_deny', 'shopify', 'pending', '2099-01-01T00:00:00Z', ?)",
                (now,),
            )
        master = _auth_headers()
        ro_tok = create_scoped_token("m3-ro", ["read-only"])["token"]
        vault_tok = create_scoped_token("m3-vault", ["read-only", "vault"])["token"]
        scoped_tok = create_scoped_token("m3-scoped", ["read-only", "browser-control", "vault"], profile_ids=["pf_m3_ok"])["token"]

        # Credential pools require vault/admin and block external AI & profile-scoped callers
        assert client.get("/api/v1/registration/emails", headers=_auth_headers(ro_tok)).status_code == 403
        assert client.get("/api/v1/registration/emails", headers=_auth_headers(agent="codex")).status_code == 403
        assert client.get("/api/v1/registration/emails", headers=_auth_headers(scoped_tok)).status_code == 403
        r_em = client.get("/api/v1/registration/emails", headers=_auth_headers(vault_tok))
        assert r_em.status_code == 200
        assert "CANARY_REG_EMAIL_PW" not in r_em.text

        # Profile-scoped caller only sees pf_m3_ok attempts & takeovers
        r_att = client.get("/api/v1/registration/attempts", headers=_auth_headers(scoped_tok))
        assert r_att.status_code == 200
        att_pids = {a["profile_id"] for a in r_att.json()["data"]["items"]}
        assert att_pids == {"pf_m3_ok"}

        r_tk = client.get("/api/v1/registration/takeovers", headers=_auth_headers(scoped_tok))
        assert r_tk.status_code == 200
        tk_pids = {t["profile_id"] for t in r_tk.json()["data"]["items"]}
        assert tk_pids == {"pf_m3_ok"}

        # Profile-scoped caller denied mutations on /api/v1/registration/*
        assert client.post(
            "/api/v1/registration/tasks",
            headers=_auth_headers(scoped_tok),
            json={"platform": "shopify", "template_key": "generic_custom"},
        ).status_code == 403

        # MCP tools registered & dispatch cleanly over _request -> FastAPI TestClient
        tools_dict = mcp_server.mcp._tool_manager._tools
        expected_tools = {
            "ipguard_check_proxy",
            "ipguard_list_ledger",
            "reg_import_resources",
            "reg_create_task",
            "reg_task_status",
            "reg_resolve_takeover",
            "reg_attribution_report",
        }
        assert expected_tools <= set(tools_dict.keys())

        def _client_request(method: str, path: str, **kwargs):
            api_path = path if path.startswith("/api/") else f"/api/v1{path}"
            resp = client.request(method, api_path, headers=master, **kwargs)
            assert resp.status_code < 400, f"{method} {api_path} -> {resp.status_code}: {resp.text}"
            body = resp.json()
            return body.get("data", body)

        monkeypatch.setattr(mcp_server, "_request", _client_request)

        imp_res = mcp_server.reg_import_resources("personas", country_code="US", count=2)
        assert len(imp_res["items"]) == 2
        led_res = mcp_server.ipguard_list_ledger()
        assert "ledger" in led_res and "subnets" in led_res
        status_res = mcp_server.reg_task_status()
        assert "tasks" in status_res and "takeovers" in status_res
        tk_res = mcp_server.reg_resolve_takeover("rtk_ok", "abandon", note="MCP abandoned")
        assert tk_res["status"] == "abandoned"
        attr_res = mcp_server.reg_attribution_report()
        assert "total_attempts" in attr_res

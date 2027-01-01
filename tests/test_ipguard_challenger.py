"""Gate 2 adversarial & real-Chromium regression tests for M1–M4 IPGuard & Registration."""

from __future__ import annotations

import base64
from email.utils import formatdate
import http.server
import inspect
import json
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import threading
import time

from fastapi.testclient import TestClient
import pytest

from moltskin.services.core import (
    cdp,
    chromium,
    config,
    db,
    ipguard_gate,
    ipguard_probe_runner,
    ipguard_sidecar,
    launcher,
    main as app_main,
    reg_orchestrator,
    reg_resources,
    reg_templates,
    task_state,
    vault,
)
from moltskin.services.core.security import create_scoped_token, get_token

_PNG_1X1_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"
    "+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def _native_chromium_path() -> str:
    env_bin = os.environ.get("MOLTSKIN_CHROMIUM_BINARY", "").strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    default_bin = (
        Path(__file__).resolve().parents[1]
        / "data"
        / "kernels"
        / "159.0.8154.113"
        / "Moltskin Browser.app"
        / "Contents"
        / "MacOS"
        / "Chromium"
    )
    if default_bin.is_file():
        return str(default_bin)
    return ""


_NATIVE_ENABLED = (
    os.environ.get("MOLTSKIN_TEST_NATIVE_BROWSERS", "").strip() == "1"
    and bool(_native_chromium_path())
)


# ---------------------------------------------------------------------------
# Offline regression tests for empirical defects found in Gate 2
# ---------------------------------------------------------------------------


def test_challenger_probe_runner_prepare_launch_signature(data_dir: Path, monkeypatch):
    """ipguard_probe_runner.run_work must pass only valid kwargs to chromium.prepare_launch."""
    sig = inspect.signature(chromium.prepare_launch)
    seen_calls: list[dict] = []

    def _validated_prepare(*args, **kwargs):
        # Raises TypeError immediately if any unsupported kwarg (e.g. browser_timezone) is passed.
        sig.bind(*args, **kwargs)
        seen_calls.append(kwargs)
        return ["/bin/echo", "mock"], "159.0.8154.113"

    async def _noop_drive(*_args, **_kwargs):
        return None

    class _DummyProc:
        def poll(self):
            return 0

        def terminate(self):
            pass

        def wait(self, timeout=None):
            return 0

    monkeypatch.setattr(chromium, "prepare_launch", _validated_prepare)
    monkeypatch.setattr(ipguard_probe_runner, "_drive_probe_session", _noop_drive)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: _DummyProc())

    ipguard_probe_runner.run_work(
        {
            "run_id": "sig_check",
            "address": "93.184.216.34",
            "country_code": "US",
            "browser_timezone": "America/New_York",
        },
        emit=lambda _ev: None,
    )
    assert len(seen_calls) == 1, "chromium.prepare_launch was never reached (crashed before bind)"


def test_challenger_capture_evidence_png_uses_data_base64(data_dir: Path, monkeypatch):
    """reg_orchestrator._capture_evidence_png must read cdp.screenshot()['data_base64']."""
    monkeypatch.setattr(
        cdp,
        "screenshot",
        lambda _pdir: {
            "target_id": "t_1",
            "format": "png",
            "mime_type": "image/png",
            "data_base64": _PNG_1X1_B64,
        },
    )
    out_path = reg_orchestrator._capture_evidence_png(data_dir, "ratt_test1", "takeover_turnstile")
    assert out_path, "Expected non-empty PNG path from _capture_evidence_png"
    p = Path(out_path)
    assert p.is_file()
    assert p.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")


def test_challenger_detect_challenge_catches_dom_widgets_without_visible_text(data_dir: Path, monkeypatch):
    """_detect_challenge must catch Turnstile/DataDome DOM/script markers even when body.innerText is clean."""
    html_turnstile = (
        '<html><head><title>Sign Up</title></head><body>'
        '<div class="cf-turnstile" data-sitekey="0x4AAAAAA"></div>'
        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
        '<form><input type="email" name="email"><button type="submit">Create</button></form>'
        "</body></html>"
    )
    monkeypatch.setattr(
        cdp,
        "snapshot",
        lambda *_a, **_kw: {
            "url": "https://example.test/signup",
            "title": "Sign Up",
            "text": "Create",
            "elements": [
                {"tag": "input", "type": "email", "name": "email", "id": "", "text": "", "aria_label": ""},
                {"tag": "button", "type": "submit", "name": "", "id": "", "text": "Create", "aria_label": ""},
            ],
        },
    )
    monkeypatch.setattr(
        cdp,
        "evaluate",
        lambda *_a, **_kw: html_turnstile,
        raising=False,
    )
    ch = reg_orchestrator._detect_challenge(data_dir)
    assert ch is not None and ch[0] == "turnstile", f"Hidden .cf-turnstile widget was not detected: {ch}"


# ---------------------------------------------------------------------------
# Adversarial 1-IP-1-Account, Crash Recovery & Security Matrix Tests
# ---------------------------------------------------------------------------


def test_challenger_concurrent_lease_same_ip_and_subnet24(data_dir: Path):
    db.init_db()
    n = 12
    winners_ip: list[str] = []
    errors_ip: list[str] = []
    b1 = threading.Barrier(n)

    def _w1(i: int) -> None:
        b1.wait()
        try:
            r = ipguard_gate.acquire_exit_ip_lease("93.184.216.50", f"pf_c1_{i}", platform="shopify")
            winners_ip.append(r["lease_token"])
        except ipguard_gate.IPGateError as exc:
            errors_ip.append(exc.code)

    ts1 = [threading.Thread(target=_w1, args=(i,)) for i in range(n)]
    for t in ts1:
        t.start()
    for t in ts1:
        t.join()
    assert len(winners_ip) == 1
    assert len(errors_ip) == n - 1
    assert set(errors_ip) == {"IP_LEASED_BY_OTHER"}

    winners_sub: list[str] = []
    errors_sub: list[str] = []
    b2 = threading.Barrier(n)

    def _w2(i: int) -> None:
        b2.wait()
        try:
            r = ipguard_gate.acquire_exit_ip_lease(f"93.184.217.{10 + i}", f"pf_c2_{i}", platform="claude")
            winners_sub.append(r["exit_ip"])
        except ipguard_gate.IPGateError as exc:
            errors_sub.append(exc.code)

    ts2 = [threading.Thread(target=_w2, args=(i,)) for i in range(n)]
    for t in ts2:
        t.start()
    for t in ts2:
        t.join()
    assert len(winners_sub) == 1
    assert len(errors_sub) == n - 1
    assert set(errors_sub) == {"SUBNET24_CONCURRENCY_LIMIT"}


def test_challenger_locked_permanent_blocks_second_reg_for_same_and_other_profile(data_dir: Path):
    db.init_db()
    ipguard_gate.lock_exit_ip_permanent("93.184.218.50", "pf_owner", "chatgpt", account_hint="owner@x.test")

    for pid, plat in (("pf_other", "chatgpt"), ("pf_other", "claude"), ("pf_owner", "chatgpt"), ("pf_owner", "claude")):
        with pytest.raises(ipguard_gate.IPGateError) as exc:
            ipguard_gate.acquire_exit_ip_lease("93.184.218.50", pid, platform=plat)
        assert exc.value.code == "IP_ALREADY_CONSUMED"

    with db.session() as conn:
        ts = db.now()
        conn.execute(
            "INSERT INTO proxies(id, name, protocol, host, port, exit_ip, status, created_at, updated_at) "
            "VALUES ('px_lp', 'LP', 'http', '93.184.218.50', 8080, '93.184.218.50', 'ok', ?, ?)",
            (ts, ts),
        )
        conn.execute(
            "INSERT INTO profiles(id, name, proxy_id, status, user_data_dir, created_at, updated_at) "
            "VALUES ('pf_owner', 'Owner', 'px_lp', 'ready', ?, ?, ?)",
            (str(config.PROFILES_DIR / "pf_owner"), ts, ts),
        )
        conn.execute(
            "INSERT INTO profiles(id, name, proxy_id, status, user_data_dir, created_at, updated_at) "
            "VALUES ('pf_other', 'Other', 'px_lp', 'ready', ?, ?, ?)",
            (str(config.PROFILES_DIR / "pf_other"), ts, ts),
        )
        owner = conn.execute("SELECT * FROM profiles WHERE id='pf_owner'").fetchone()
        other = conn.execute("SELECT * FROM profiles WHERE id='pf_other'").fetchone()
        px = dict(conn.execute("SELECT * FROM proxies WHERE id='px_lp'").fetchone())

        ipguard_gate.check_pre_launch_ip_gate(conn, owner, px, registration_mode=False)
        with pytest.raises(launcher.LaunchError) as exc_same:
            ipguard_gate.check_pre_launch_ip_gate(conn, owner, px, registration_mode=True)
        assert exc_same.value.code == "IP_ALREADY_CONSUMED"

        with pytest.raises(launcher.LaunchError) as exc_other:
            ipguard_gate.check_pre_launch_ip_gate(conn, other, px, registration_mode=False)
        assert exc_other.value.code == "IP_ALREADY_CONSUMED"


def test_challenger_crash_recovery_target_reached_quarantines(data_dir: Path):
    db.init_db()
    with db.session() as conn:
        ts = db.now()
        conn.execute(
            "INSERT INTO reg_tasks(id, name, platform, template_key, status, created_at, updated_at) "
            "VALUES ('rt_cr', 'Crash', 'shopify', 'shopify_signup', 'running', ?, ?)",
            (ts, ts),
        )
        l1 = ipguard_gate.acquire_exit_ip_lease("93.184.219.1", "pf_cr1", task_id="rt_cr", platform="shopify", conn=conn)
        ipguard_gate.mark_exit_ip_target_reached("93.184.219.1", l1["lease_token"], conn=conn)
        conn.execute(
            "INSERT INTO reg_attempts(id, task_id, attempt_index, exit_ip, subnet24, target_reached, status, created_at, updated_at) "
            "VALUES ('ra_cr1', 'rt_cr', 1, '93.184.219.1', '93.184.219.0/24', 1, 'running', ?, ?)",
            (ts, ts),
        )
        ipguard_gate.acquire_exit_ip_lease("93.184.220.1", "pf_cr2", task_id="rt_cr", platform="shopify", conn=conn)
        conn.execute(
            "INSERT INTO reg_attempts(id, task_id, attempt_index, exit_ip, subnet24, target_reached, status, created_at, updated_at) "
            "VALUES ('ra_cr2', 'rt_cr', 2, '93.184.220.1', '93.184.220.0/24', 0, 'preflight', ?, ?)",
            (ts, ts),
        )

    task_state.recover_interrupted()
    by_ip = {r["exit_ip"]: r for r in ipguard_gate.list_ledger()}
    assert by_ip["93.184.219.1"]["status"] == "quarantined"
    assert by_ip["93.184.220.1"]["status"] == "available"


def test_challenger_security_auth_matrix(data_dir: Path):
    db.init_db()
    reg_resources.import_emails(items=[{"email": "sec@test.com", "password": "pw", "imap_host": "imap.test.com"}])
    reg_resources.import_phones(items=[{"phone": "+12025550111", "country_code": "US"}])
    with db.session() as conn:
        ts = db.now()
        conn.execute(
            "INSERT INTO reg_tasks(id, name, platform, template_key, status, created_at, updated_at) "
            "VALUES ('rt_s', 'Sec', 'custom', 'generic_custom', 'running', ?, ?)",
            (ts, ts),
        )
        conn.execute(
            "INSERT INTO profiles(id, name, status, user_data_dir, created_at, updated_at) "
            "VALUES ('pf_ok', 'A', 'ready', ?, ?, ?)",
            (str(config.PROFILES_DIR / "pf_ok"), ts, ts),
        )
        conn.execute(
            "INSERT INTO profiles(id, name, status, user_data_dir, created_at, updated_at) "
            "VALUES ('pf_no', 'B', 'ready', ?, ?, ?)",
            (str(config.PROFILES_DIR / "pf_no"), ts, ts),
        )
        conn.execute(
            "INSERT INTO reg_attempts(id, task_id, attempt_index, profile_id, status, created_at, updated_at) "
            "VALUES ('ra_ok', 'rt_s', 1, 'pf_ok', 'running', ?, ?)",
            (ts, ts),
        )
        conn.execute(
            "INSERT INTO reg_attempts(id, task_id, attempt_index, profile_id, status, created_at, updated_at) "
            "VALUES ('ra_no', 'rt_s', 2, 'pf_no', 'running', ?, ?)",
            (ts, ts),
        )
        conn.execute(
            "INSERT INTO reg_takeovers(id, attempt_id, task_id, profile_id, platform, status, expires_at, created_at) "
            "VALUES ('rk_ok', 'ra_ok', 'rt_s', 'pf_ok', 'custom', 'pending', ?, ?)",
            (ts, ts),
        )
        conn.execute(
            "INSERT INTO reg_takeovers(id, attempt_id, task_id, profile_id, platform, status, expires_at, created_at) "
            "VALUES ('rk_no', 'ra_no', 'rt_s', 'pf_no', 'custom', 'pending', ?, ?)",
            (ts, ts),
        )

    ro_tok = create_scoped_token("ro", ["read-only"])["token"]
    prof_tok = create_scoped_token("prof", ["read-only", "browser-control"], profile_ids=["pf_ok"])["token"]
    master_tok = get_token()

    client = TestClient(app_main.app)
    for secret_route in (
        "/api/v1/ipguard/config",
        "/api/v1/registration/emails",
        "/api/v1/registration/phones",
    ):
        assert client.get(secret_route, headers={"Authorization": f"Bearer {ro_tok}"}).status_code == 403
        assert (
            client.get(
                secret_route,
                headers={"Authorization": f"Bearer {master_tok}", "X-Moltskin-Agent": "claude"},
            ).status_code
            == 403
        )
        assert client.get(secret_route, headers={"Authorization": f"Bearer {prof_tok}"}).status_code == 403

    for scoped_route in ("/api/v1/registration/attempts", "/api/v1/registration/takeovers"):
        resp = client.get(scoped_route, headers={"Authorization": f"Bearer {prof_tok}"})
        assert resp.status_code == 200
        pids = [item["profile_id"] for item in resp.json()["data"]["items"]]
        assert "pf_ok" in pids and "pf_no" not in pids


def test_challenger_select_clean_proxy_skips_go_failed_platform(data_dir: Path, monkeypatch):
    """_select_clean_proxy Go Sidecar fallback must skip proxies whose Go run failed for the platform."""
    db.init_db()
    with db.session() as conn:
        ts = db.now()
        conn.execute(
            "INSERT INTO proxies(id, name, protocol, host, port, exit_ip, country, timezone, status, created_at, updated_at) "
            "VALUES ('px_gofail', 'GoFail', 'http', '93.184.216.70', 8080, '93.184.216.70', 'US', 'America/New_York', 'ok', ?, ?)",
            (ts, ts),
        )

    class _FakeClient:
        def list_runs(self, **_kw):
            return {
                "runs": [
                    {
                        "id": "run_shopify_fail",
                        "address": "93.184.216.70",
                        "status": "completed",
                        "verdict": "fail",
                        "result": {
                            "attributes": {
                                "shopify_status": "challenge",
                                "platform_checks": {"shopify": "fail"},
                            }
                        },
                    }
                ]
            }

    monkeypatch.setattr(ipguard_sidecar.sidecar_manager, "status", lambda: {"running": True})
    monkeypatch.setattr(ipguard_sidecar, "get_client", lambda: _FakeClient())

    picked = reg_orchestrator._select_clean_proxy("shopify", preferred_proxy_ids=["px_gofail"])
    assert picked is None, f"Expected None when Go Sidecar reports shopify=fail, got {picked}"


def test_challenger_distill_sop_excludes_ephemeral_snap_refs(data_dir: Path):
    """distill_sop_from_trace must never persist ephemeral per-session snap-ref: selectors."""
    db.init_db()
    distilled = reg_templates.distill_sop_from_trace(
        key="distilled_no_snapref",
        platform="custom",
        start_url="https://example.test/signup",
        trace=[
            {"step": "1:navigate", "status": "ok", "action": "navigate", "url": "{start_url}"},
            {
                "step": "2:type_human",
                "status": "ok",
                "action": "type_human",
                "selector": "snap-ref:04dae440:3:1:4980507f",
                "intent": "email",
                "value": "{email}",
            },
            {
                "step": "3:click_human",
                "status": "ok",
                "action": "click_human",
                "selector": "snap-ref:04dae440:7:3:1ffb5f9c",
                "intent": "continue submit",
            },
            {
                "step": "4:assert_success",
                "status": "ok",
                "action": "assert_success",
                "url_contains": "done",
                "text_contains": "welcome",
            },
        ],
    )
    for step in distilled["steps"]:
        sel = str(step.get("selector") or "")
        assert not sel.startswith("snap-ref:"), f"Ephemeral snap-ref persisted in distilled SOP: {step}"
        assert not sel.startswith("frame-ref:"), f"Ephemeral frame-ref persisted in distilled SOP: {step}"


def test_challenger_distill_sop_preserves_source_template_start_url(data_dir: Path):
    """distill_sop_from_trace(attempt_id=...) must inherit start_url from source template/trace when options lacks it."""
    db.init_db()
    reg_orchestrator.upsert_template(
        {
            "key": "src_tpl_url",
            "platform": "mockt2",
            "vertical": "custom",
            "label": "Source URL Template",
            "start_url": "https://signup.example.test/register",
            "steps": [{"action": "navigate", "url": "{start_url}"}],
        }
    )
    with db.session() as conn:
        ts = db.now()
        conn.execute(
            "INSERT INTO reg_tasks(id, name, platform, template_key, options_json, status, created_at, updated_at) "
            "VALUES ('rt_u', 'U', 'mockt2', 'src_tpl_url', '{}', 'completed', ?, ?)",
            (ts, ts),
        )
        conn.execute(
            "INSERT INTO reg_attempts(id, task_id, attempt_index, status, trace_json, created_at, updated_at) "
            "VALUES ('ra_u', 'rt_u', 1, 'completed', ?, ?, ?)",
            (
                json.dumps(
                    [
                        {
                            "step": "1:navigate",
                            "status": "ok",
                            "detail": "https://signup.example.test/register",
                            "action": "navigate",
                            "url": "{start_url}",
                        }
                    ]
                ),
                ts,
                ts,
            ),
        )

    distilled = reg_templates.distill_sop_from_trace(attempt_id="ra_u", key="distilled_with_url")
    assert distilled["start_url"] == "https://signup.example.test/register", (
        f"Expected inherited start_url, got {distilled['start_url']!r}"
    )


# ---------------------------------------------------------------------------
# Real Moltskin Chromium 159 End-to-End Regression Tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(not _NATIVE_ENABLED, reason="Requires MOLTSKIN_TEST_NATIVE_BROWSERS=1 and real Chromium 159")
def test_challenger_native_probe_runner_end_to_end(data_dir: Path, monkeypatch):
    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def do_GET(self):
            pages = {
                "/google": '<html><head><title>stripe checkout demo - Google Search</title></head><body><div id="fbar">United States</div><a href="https://checkout.stripe.dev">stripe checkout</a></body></html>',
                "/iprisk": "<html><head><title>IPRisk</title></head><body>IP: 93.184.216.34</body></html>",
                "/stripe": '<html><head><title>Stripe</title></head><body><form><input name="cardnumber"/><button>Pay</button></form></body></html>',
                "/claude": "<html><head><title>Claude</title></head><body>Continue to Claude</body></html>",
                "/chatgpt": '<html><head><title>ChatGPT</title></head><body><div class="cf-turnstile" data-sitekey="0x4AAAAAA"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script><p>Sign up</p></body></html>',
                "/etsy": "<html><head><title>Etsy</title></head><body><script>window.dd = {rt:'c'};</script><p>Etsy Shop</p></body></html>",
                "/shopify": "<html><head><title>Shopify</title></head><body><h1>Create your store on Shopify</h1></body></html>",
            }
            raw = pages.get(self.path.split("?", 1)[0], "<html><body>ok</body></html>").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        allow_reuse_address = True

    srv = _Server(("127.0.0.1", 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        overrides = {
            "google_browser": f"{base}/google",
            "iprisk_environment": f"{base}/iprisk",
            "stripe_checkout": f"{base}/stripe",
            "claude_web": f"{base}/claude",
            "chatgpt_web": f"{base}/chatgpt",
            "ipinfo_cv_claude": f"{base}/claude",
            "cleanip_claude": f"{base}/claude",
            "google_scholar": f"{base}/claude",
            "perplexity_browser": f"{base}/claude",
            "gemini_browser": f"{base}/claude",
            "github_browser": f"{base}/claude",
            "etsy_datadome": f"{base}/etsy",
            "shopify_browser": f"{base}/shopify",
        }
        monkeypatch.setenv("MOLTSKIN_CHROMIUM_BINARY", _native_chromium_path())
        monkeypatch.setenv("MOLTSKIN_KEY_BACKEND", "file")
        monkeypatch.setenv("IPGUARD_PROBE_BASE_URLS_JSON", json.dumps(overrides))

        events: list[dict] = []
        ipguard_probe_runner.run_work(
            {
                "run_id": "native_probe",
                "address": "93.184.216.34",
                "country_code": "US",
                "browser_timezone": "America/New_York",
            },
            emit=events.append,
        )
        assert not list(config.RUN_DIR.glob("ipg_probe_*"))
        checks = {ev["check"]["name"]: ev["check"] for ev in events if "check" in ev}
        artifacts = {ev["artifact"]["name"]: ev["artifact"] for ev in events if "artifact" in ev}
        assert checks["google_browser"]["state"] == "pass"
        assert checks["shopify_browser"]["state"] == "pass"
        assert checks["chatgpt_web"]["state"] == "fail" and checks["chatgpt_web"].get("challenge") is True
        assert checks["etsy_datadome"]["state"] == "fail" and checks["etsy_datadome"].get("challenge") is True
        for a in artifacts.values():
            raw = base64.b64decode(a["png"])
            assert len(raw) <= 1048576
            assert raw.startswith(b"\x89PNG\r\n\x1a\n")
    finally:
        srv.server_close()


@pytest.mark.skipif(not _NATIVE_ENABLED, reason="Requires MOLTSKIN_TEST_NATIVE_BROWSERS=1 and real Chromium 159")
def test_challenger_native_reg_orchestrator_clean_and_takeover(data_dir: Path, monkeypatch):
    monkeypatch.setenv("MOLTSKIN_CHROMIUM_BINARY", _native_chromium_path())
    monkeypatch.setenv("MOLTSKIN_KEY_BACKEND", "file")
    db.init_db()

    class _RegHandler(http.server.BaseHTTPRequestHandler):
        cleared = False

        def log_message(self, *_args):
            pass

        def do_GET(self):
            if self.path == "/clean":
                body = (
                    '<html><head><title>Register</title></head><body>'
                    '<form method="POST" action="/otp">'
                    '<input type="email" name="email"/><input type="password" name="password"/>'
                    '<button type="submit">Continue</button></form></body></html>'
                )
            elif self.path == "/otp":
                body = (
                    '<html><head><title>OTP</title></head><body>'
                    '<form method="POST" action="/success">'
                    '<input type="text" name="email_otp"/><input type="text" name="sms_otp"/>'
                    '<button type="submit">Verify</button></form></body></html>'
                )
            elif self.path == "/success":
                body = "<html><head><title>Welcome</title></head><body><h1>Welcome! Account created</h1></body></html>"
            elif self.path == "/turnstile":
                if _RegHandler.cleared:
                    body = (
                        '<html><head><title>Register</title></head><body>'
                        '<form method="POST" action="/success">'
                        '<input type="email" name="email"/><input type="password" name="password"/>'
                        '<button type="submit">Create</button></form></body></html>'
                    )
                else:
                    body = (
                        '<html><head><title>Sign Up</title></head><body>'
                        '<div class="cf-turnstile" data-sitekey="0x4AAAAAA"></div>'
                        '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
                        '<form method="POST" action="/success">'
                        '<input type="email" name="email"/><input type="password" name="password"/>'
                        '<button type="submit">Create</button></form></body></html>'
                    )
            elif self.path.startswith("/sms"):
                raw = json.dumps({"messages": [{"phone": "+12025550199", "body": "Code: 739104"}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            else:
                body = "not found"
            raw = body.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self):
            ln = int(self.headers.get("Content-Length") or 0)
            if ln:
                _ = self.rfile.read(ln)
            loc = "/otp" if self.path == "/otp" else "/success"
            self.send_response(303)
            self.send_header("Location", loc)
            self.end_headers()

    class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        allow_reuse_address = True

    srv = _Server(("127.0.0.1", 0), _RegHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    base = f"http://127.0.0.1:{port}"

    # Minimal plain IMAP server
    imap_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    imap_sock.bind(("127.0.0.1", 0))
    imap_sock.listen(4)
    imap_port = imap_sock.getsockname()[1]
    imap_stop = threading.Event()

    def _imap_loop():
        while not imap_stop.is_set():
            imap_sock.settimeout(0.2)
            try:
                c, _ = imap_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                c.settimeout(5.0)
                c.sendall(b"* OK ready\r\n")
                buf = b""
                raw_msg = (
                    b"From: no-reply@mock.test\r\nSubject: OTP\r\n"
                    + f"Date: {formatdate(usegmt=True)}\r\n".encode("ascii")
                    + b"Content-Type: text/plain\r\n\r\nCode 482913\r\n"
                )
                while True:
                    chunk = c.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                    while b"\r\n" in buf:
                        line, buf = buf.split(b"\r\n", 1)
                        parts = line.decode("utf-8", errors="replace").split(" ", 2)
                        if len(parts) < 2:
                            continue
                        tag, cmd = parts[0], parts[1].upper()
                        if cmd == "CAPABILITY":
                            c.sendall(b"* CAPABILITY IMAP4rev1\r\n" + f"{tag} OK CAPABILITY completed\r\n".encode())
                        elif cmd in ("SELECT", "EXAMINE"):
                            c.sendall(b"* 1 EXISTS\r\n" + f"{tag} OK [READ-ONLY] {cmd} completed\r\n".encode())
                        elif cmd == "SEARCH":
                            c.sendall(b"* SEARCH 1\r\n" + f"{tag} OK SEARCH completed\r\n".encode())
                        elif cmd == "FETCH":
                            c.sendall(f"* 1 FETCH (RFC822 {{{len(raw_msg)}}}\r\n".encode() + raw_msg + b")\r\n" + f"{tag} OK FETCH completed\r\n".encode())
                        elif cmd == "LOGOUT":
                            c.sendall(b"* BYE\r\n" + f"{tag} OK LOGOUT completed\r\n".encode())
                            break
                        else:
                            c.sendall(f"{tag} OK {cmd} completed\r\n".encode())
            finally:
                c.close()

    threading.Thread(target=_imap_loop, daemon=True).start()

    try:
        with db.session() as conn:
            ts = db.now()
            for idx, ip in enumerate(("93.184.216.10", "93.184.217.10", "93.184.218.10"), start=1):
                conn.execute(
                    "INSERT INTO proxies(id, name, protocol, host, port, exit_ip, country, timezone, status, created_at, updated_at) "
                    "VALUES (?, ?, 'http', '127.0.0.1', ?, ?, 'US', 'America/New_York', 'ok', ?, ?)",
                    (f"px_{idx}", f"Mock-{idx}", port, ip, ts, ts),
                )

        reg_resources.import_emails(items=[{
            "email": "u1@mock.test", "password": "pw", "provider": "imap",
            "imap_host": "127.0.0.1", "imap_port": imap_port, "imap_use_ssl": False,
        }])
        reg_resources.import_phones(items=[{
            "phone": "+12025550199", "country_code": "US",
            "provider_type": "custom_api", "provider_ref": f"{base}/sms",
        }])
        reg_orchestrator.upsert_template({
            "key": "ch_clean",
            "platform": "mocksite",
            "vertical": "custom",
            "label": "Clean",
            "start_url": f"{base}/clean",
            "steps": [
                {"action": "navigate", "url": "{start_url}"},
                {"action": "check_challenge"},
                {"action": "type_human", "selector": "input[name='email']", "value": "{email}"},
                {"action": "type_human", "selector": "input[name='password']", "value": "{password}"},
                {"action": "click_human", "selector": "button[type='submit']"},
                {"action": "wait", "selector": "input[name='email_otp']", "timeout": 10},
                {"action": "fetch_email_otp", "selector": "input[name='email_otp']", "timeout": 10},
                {"action": "fetch_sms_otp", "selector": "input[name='sms_otp']", "timeout": 10},
                {"action": "click_human", "selector": "button[type='submit']"},
                {"action": "wait", "seconds": 0.6},
                {"action": "assert_success", "url_contains": "success", "text_contains": "welcome"},
            ],
        })
        t_clean = reg_orchestrator.create_and_start_task(
            name="Clean",
            platform="mocksite",
            template_key="ch_clean",
            target_count=1,
            max_concurrency=1,
            auto_retry_clean_ip=False,
            options={"headless": True, "proxy_ids": ["px_1"], "require_email": True, "require_phone": True},
            start_async=False,
        )
        assert t_clean["status"] == "completed"
        assert t_clean["succeeded_count"] == 1
        with db.session() as conn:
            vault._ensure_table(conn)
            assert conn.execute("SELECT COUNT(*) FROM vault_items").fetchone()[0] == 1
        ledger = {r["exit_ip"]: r for r in ipguard_gate.list_ledger()}
        assert ledger["93.184.216.10"]["status"] == "locked_permanent"

        # Case B: hidden turnstile -> pause with screenshot -> abandon -> quarantine + clean IP retry
        reg_orchestrator.upsert_template({
            "key": "ch_turnstile",
            "platform": "mocksite",
            "vertical": "custom",
            "label": "Turnstile",
            "start_url": f"{base}/turnstile",
            "steps": [
                {"action": "navigate", "url": "{start_url}"},
                {"action": "check_challenge"},
                {"action": "type_human", "selector": "input[name='email']", "value": "{email}"},
                {"action": "type_human", "selector": "input[name='password']", "value": "{password}"},
                {"action": "click_human", "selector": "button[type='submit']"},
                {"action": "wait", "seconds": 0.6},
                {"action": "assert_success", "url_contains": "success", "text_contains": "welcome"},
            ],
        })
        t_cap = reg_orchestrator.create_and_start_task(
            name="Turnstile",
            platform="mocksite",
            template_key="ch_turnstile",
            target_count=1,
            max_concurrency=1,
            auto_retry_clean_ip=True,
            takeover_timeout_sec=20,
            options={"headless": True, "proxy_ids": ["px_2", "px_3"]},
            start_async=True,
        )
        tk_item = None
        for _ in range(40):
            tks = [t for t in reg_orchestrator.list_takeovers(status="pending") if t["task_id"] == t_cap["id"]]
            if tks:
                tk_item = tks[0]
                break
            time.sleep(0.25)
        assert tk_item is not None, "Expected Turnstile takeover pause"
        assert tk_item["screenshot_path"] and Path(tk_item["screenshot_path"]).is_file()
        _RegHandler.cleared = True
        reg_orchestrator.resolve_takeover(tk_item["id"], "abandon", note="abort & retry clean")
        for _ in range(60):
            dt = reg_orchestrator.get_task(t_cap["id"])
            if dt and dt["status"] in ("completed", "failed", "cancelled"):
                break
            time.sleep(0.25)
        dt = reg_orchestrator.get_task(t_cap["id"])
        assert dt is not None and dt["status"] == "completed"
        ledger = {r["exit_ip"]: r for r in ipguard_gate.list_ledger()}
        assert ledger["93.184.217.10"]["status"] == "quarantined"
        assert ledger["93.184.218.10"]["status"] == "locked_permanent"
    finally:
        imap_stop.set()
        imap_sock.close()
        srv.server_close()

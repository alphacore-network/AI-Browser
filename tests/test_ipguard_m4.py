"""Milestone 4 tests: vertical SOP templates (15+), SOP distillation, attribution engine/API/CSV/MCP & scale benchmark."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from moltskin.services.core import (
    db,
    main,
    mcp_server,
    reg_attribution,
    reg_templates,
)
from moltskin.services.core.security import create_scoped_token, get_token
from scripts import bench_ipguard_reg_scale


def _auth_headers(token: str | None = None) -> dict[str, str]:
    return {"Authorization": f"Bearer {token or get_token()}"}


def test_m4_vertical_templates_custom_builder_and_distillation(data_dir: Path):
    db.init_db()

    builtins = reg_templates.list_builtin_templates()
    keys = {t["key"] for t in builtins}
    expected_ai = {"claude", "chatgpt", "gemini", "perplexity"}
    expected_social = {"x", "tiktok", "instagram", "reddit", "youtube", "github"}
    expected_ecom = {"amazon", "etsy", "shopify", "stripe", "paypal"}
    assert expected_ai <= keys
    assert expected_social <= keys
    assert expected_ecom <= keys
    assert "generic_custom" in keys
    assert len(builtins) >= 16

    for tpl in builtins:
        actions = [s.get("action") for s in tpl["steps"]]
        assert "navigate" in actions
        assert "check_challenge" in actions
        assert "assert_success" in actions

    # Custom schema-driven template builder
    custom = reg_templates.build_custom_template(
        key="my_custom_shop",
        platform="myshop",
        label="My Custom Shop SOP",
        start_url="https://shop.example.com/register",
        steps=[
            {"action": "navigate", "url": "{start_url}"},
            {"action": "check_challenge"},
            {"action": "type_human", "selector": "#email", "value": "{email}", "intent": "email"},
            {"action": "click_human", "selector": "#submit", "intent": "submit"},
            {"action": "assert_success", "url_contains": "dashboard"},
        ],
    )
    assert custom["vertical"] == "custom"
    assert len(custom["steps"]) == 5

    # Seed an attempt trace and distill SOP into reg_templates
    now = db.now()
    with db.session() as conn:
        conn.execute(
            "INSERT INTO reg_tasks(id, name, platform, template_key, status, created_at, updated_at) "
            "VALUES ('rtask_dist', 'Distill', 'shopify', 'shopify', 'completed', ?, ?)",
            (now, now),
        )
        conn.execute(
            "INSERT INTO reg_attempts(id, task_id, status, track_used, trace_json, created_at, updated_at) "
            "VALUES ('ratt_dist', 'rtask_dist', 'completed', 'side_agent_dom', ?, ?, ?)",
            (
                '[{"step":"1:navigate","status":"ok","detail":"https://accounts.shopify.com/signup"},'
                '{"step":"2:type_human","status":"ok","intent":"email","value":"{email}"},'
                '{"step":"3:click_human","status":"ok","intent":"submit"},'
                '{"step":"4:assert_success","status":"ok"}]',
                now,
                now,
            ),
        )

    with TestClient(main.app, base_url="http://127.0.0.1:8765") as client:
        master = _auth_headers()
        r_list = client.get("/api/v1/registration/templates", headers=master)
        assert r_list.status_code == 200
        api_keys = {t["key"] for t in r_list.json()["data"]["items"]}
        assert (expected_ai | expected_social | expected_ecom) <= api_keys

        r_dist = client.post(
            "/api/v1/registration/templates/distill",
            headers=master,
            json={"attempt_id": "ratt_dist", "key": "shopify_recovered_v2"},
        )
        assert r_dist.status_code == 200
        d = r_dist.json()["data"]
        assert d["key"] == "shopify_recovered_v2"
        assert d["distilled"] is True
        dist_actions = [s["action"] for s in d["steps"]]
        assert "navigate" in dist_actions
        assert "check_challenge" in dist_actions
        assert "assert_success" in dist_actions

        loaded = reg_templates.get_template("shopify_recovered_v2")
        assert loaded is not None and loaded["distilled"] is True


def test_m4_attribution_recording_grouping_csv_api_and_mcp(data_dir: Path, monkeypatch):
    db.init_db()
    now = db.now()
    with db.session() as conn:
        conn.execute(
            "INSERT INTO reg_tasks(id, name, platform, template_key, status, created_at, updated_at) "
            "VALUES ('rtask_attr', 'Attr', 'shopify', 'shopify', 'completed', ?, ?)",
            (now, now),
        )
        for i in range(4):
            conn.execute(
                "INSERT INTO reg_attempts(id, task_id, status, created_at, updated_at) "
                "VALUES (?, 'rtask_attr', ?, ?, ?)",
                (f"ratt_a_{i}", "completed" if i < 2 else "failed", now, now),
            )

    reg_attribution.record_attempt_attribution(
        attempt_id="ratt_a_0",
        platform="shopify",
        template_key="shopify",
        exit_ip="45.33.32.10",
        subnet24="45.33.32.0/24",
        asn=15169,
        supplier="ResidentialAlpha",
        outcome="success",
        attribution_code="SUCCESS",
        duration_ms=1200,
    )
    reg_attribution.record_attempt_attribution(
        attempt_id="ratt_a_1",
        platform="claude",
        template_key="claude",
        exit_ip="45.33.32.11",
        subnet24="45.33.32.0/24",
        asn=15169,
        supplier="ResidentialAlpha",
        outcome="success",
        attribution_code="SUCCESS",
        duration_ms=1600,
    )
    reg_attribution.record_attempt_attribution(
        attempt_id="ratt_a_2",
        platform="shopify",
        template_key="shopify",
        exit_ip="198.51.100.10",
        subnet24="198.51.100.0/24",
        asn=64500,
        supplier="=EvilFormulaVendor",
        outcome="failure",
        attribution_code="CAPTCHA_TURNSTILE",
        challenge_kind="turnstile",
        captcha_triggered=True,
        duration_ms=900,
    )
    reg_attribution.record_attempt_attribution(
        attempt_id="ratt_a_3",
        platform="etsy",
        template_key="etsy",
        exit_ip="198.51.100.11",
        subnet24="198.51.100.0/24",
        asn=64500,
        supplier="=EvilFormulaVendor",
        outcome="failure",
        attribution_code="CAPTCHA_DATADOME",
        captcha_triggered=True,
        duration_ms=1100,
    )

    with TestClient(main.app, base_url="http://127.0.0.1:8765") as client:
        master = _auth_headers()
        ro_tok = create_scoped_token("m4-ro", ["read-only"])["token"]

        for dim in ("supplier", "subnet24", "asn", "platform", "template_key"):
            r = client.get(f"/api/v1/registration/attribution?group_by={dim}", headers=_auth_headers(ro_tok))
            assert r.status_code == 200
            data = r.json()["data"]
            assert data["group_by"] == dim
            assert data["summary"]["total_attempts"] == 4
            assert data["summary"]["succeeded"] == 2
            assert data["summary"]["failed"] == 2
            assert data["summary"]["success_rate"] == 50.0
            assert data["summary"]["captcha_triggers"] == 2
            assert data["summary"]["captcha_rate"] == 50.0
            assert len(data["groups"]) >= 2

        by_sup = client.get("/api/v1/registration/attribution?group_by=supplier", headers=master).json()["data"]
        groups_map = {g["key"]: g for g in by_sup["groups"]}
        assert groups_map["ResidentialAlpha"]["success_rate"] == 100.0
        assert groups_map["=EvilFormulaVendor"]["captcha_rate"] == 100.0
        codes_map = {c["code"]: c["count"] for c in by_sup["codes"]}
        assert codes_map["SUCCESS"] == 2
        assert codes_map["CAPTCHA_CLOUDFLARE"] == 1
        assert codes_map["CAPTCHA_DATADOME"] == 1

        # CSV export & formula injection neutralization
        r_csv = client.get("/api/v1/registration/attribution/export.csv?group_by=supplier", headers=master)
        assert r_csv.status_code == 200
        assert "text/csv" in r_csv.headers["content-type"]
        assert "'=EvilFormulaVendor" in r_csv.text
        assert "ResidentialAlpha" in r_csv.text

        # MCP reg_attribution_report calls /registration/attribution
        def _client_request(method: str, path: str, **kwargs):
            api_path = path if path.startswith("/api/") else f"/api/v1{path}"
            resp = client.request(method, api_path, headers=master, **kwargs)
            assert resp.status_code < 400
            body = resp.json()
            return body.get("data", body)

        monkeypatch.setattr(mcp_server, "_request", _client_request)
        mcp_rep = mcp_server.reg_attribution_report(group_by="asn")
        assert mcp_rep["group_by"] == "asn"
        assert mcp_rep["summary"]["total_attempts"] == 4


def test_m4_scale_concurrency_benchmark_zero_double_leases_and_zero_sqlite_busy():
    res = bench_ipguard_reg_scale.run_benchmark(windows=10, ips_count=500, with_sidecar=True)
    assert res["windows"] == 10
    assert res["ips_seeded"] == 500
    assert res["double_leases"] == 0
    assert res["sqlite_busy_errors"] == 0
    assert int(res["leases_acquired"]) > 0
    assert int(res["attribution_total"]) == int(res["leases_acquired"])


def test_m4_distill_directly_from_orchestrator_attempt_with_track2_recovery(data_dir: Path, monkeypatch):
    """Orchestrator attempt trace stores action/selector/intent/placeholders and distills cleanly without secrets."""
    import json
    from moltskin.services.core import cdp, launcher, reg_orchestrator, reg_resources

    db.init_db()
    with db.session() as conn:
        conn.execute(
            "INSERT INTO proxies(id, name, protocol, host, port, exit_ip, country, status, created_at, updated_at) "
            "VALUES ('px_m4_dist', 'DistPx', 'http', '45.33.32.20', 8080, '45.33.32.20', 'US', 'ok', ?, ?)",
            (db.now(), db.now()),
        )

    reg_resources.import_emails(
        items=[{"email": "trace_secret@example.com", "password": "SuperSecretMailPassword!99", "provider": "imap"}]
    )

    monkeypatch.setattr(launcher, "launch", lambda pid, **kw: {"pid": 12345})
    monkeypatch.setattr(launcher, "stop", lambda pid, **kw: {"stopped": True})
    monkeypatch.setattr(cdp, "navigate", lambda pdir, url, **kw: {"ok": True})
    monkeypatch.setattr(cdp, "evaluate", lambda pdir, js, **kw: {"hits": [], "html": "<html><body><form></form></body></html>"})

    def _mock_fill(pdir, sel, val, **kw):
        if sel == "#broken-email":
            raise RuntimeError("selector moved")
        return {"ok": True}

    monkeypatch.setattr(cdp, "fill", _mock_fill)
    monkeypatch.setattr(cdp, "click", lambda pdir, sel, **kw: {"ok": True})
    monkeypatch.setattr(cdp, "screenshot", lambda pdir, **kw: {"data_base64": ""})

    def _mock_snapshot(pdir, **kw):
        return {
            "url": "https://shop.example.test/welcome",
            "title": "Welcome",
            "text": "Welcome aboard",
            "elements": [
                {"ref": "#recovered-email-input", "tag": "input", "type": "email", "id": "recovered-email-input", "name": "email"}
            ],
        }

    monkeypatch.setattr(cdp, "snapshot", _mock_snapshot)

    tpl = reg_templates.build_custom_template(
        key="m4_distill_probe_tpl",
        platform="shopify",
        label="Distill Trace Probe",
        start_url="https://shop.example.test/signup",
        steps=[
            {"action": "navigate", "url": "{start_url}"},
            {"action": "type_human", "selector": "#broken-email", "intent": "email", "value": "{email}"},
            {"action": "click_human", "selector": "#submit-btn", "intent": "submit"},
            {"action": "assert_success", "text_contains": "welcome"},
        ],
    )
    reg_orchestrator.upsert_template(tpl)

    task = reg_orchestrator.create_and_start_task(
        name="M4 Distill Attempt",
        platform="shopify",
        template_key="m4_distill_probe_tpl",
        target_count=1,
        max_concurrency=1,
        options={"proxy_ids": ["px_m4_dist"], "country_code": "US"},
        start_async=False,
    )

    with db.session() as conn:
        att = conn.execute("SELECT * FROM reg_attempts WHERE task_id=?", (task["id"],)).fetchone()
    assert att is not None
    assert att["status"] == "completed"
    assert att["track_used"] == "side_agent_dom"
    trace_raw = att["trace_json"]
    assert "trace_secret@example.com" not in trace_raw
    assert "SuperSecretMailPassword!99" not in trace_raw

    trace = json.loads(trace_raw)
    email_step = next(e for e in trace if e.get("action") == "type_human" and e.get("status") == "ok")
    assert email_step["selector"] == "#recovered-email-input"
    assert email_step["value"] == "{email}"

    distilled = reg_templates.distill_sop_from_trace(attempt_id=att["id"], key="m4_distilled_from_att")
    assert distilled["distilled"] is True
    type_step = next(s for s in distilled["steps"] if s["action"] == "type_human")
    assert type_step["selector"] == "#recovered-email-input"
    assert type_step["value"] == "{email}"

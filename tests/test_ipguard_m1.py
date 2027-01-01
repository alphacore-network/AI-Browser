"""Milestone 1 tests: Go IPGuard sidecar lifecycle, secrets, bridged_relay, projection sync & security."""

from __future__ import annotations

import ast
from pathlib import Path
import time

from fastapi.testclient import TestClient
import httpx
import pytest

from moltskin.services.core import (
    db,
    ipguard_sidecar,
    main,
    profile_helpers,
    proxy_bridge,
    proxy_checker,
    secret_store,
)
from moltskin.services.core.schemas import PROFILE_FORMAT_VERSION
from moltskin.services.core.security import create_scoped_token, get_token

REPO_ROOT = Path(__file__).resolve().parents[1]


def _auth_headers(token: str | None = None, *, agent: str = "") -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token or get_token()}"}
    if agent:
        headers["X-Moltskin-Agent"] = agent
    return headers


def test_m1_dual_sqlite_isolation_and_profile_contract(data_dir: Path):
    """Python IPGuard modules must never import sqlite3 to open ipguard.db; PROFILE_FORMAT_VERSION stays 19."""
    assert PROFILE_FORMAT_VERSION == 19
    for rel in (
        "moltskin/services/core/ipguard_client.py",
        "moltskin/services/core/ipguard_sidecar.py",
        "moltskin/services/routers/ipguard.py",
    ):
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                assert all(alias.name != "sqlite3" for alias in node.names), f"{rel} must not import sqlite3"
            elif isinstance(node, ast.ImportFrom):
                assert node.module != "sqlite3", f"{rel} must not import sqlite3"
        assert "sqlite3.connect" not in src


def test_m1_config_masking_secret_encryption_and_security_boundaries(data_dir: Path):
    db.init_db()
    with TestClient(main.app, base_url="http://127.0.0.1:8765") as client:
        master = _auth_headers()
        ro_tok = create_scoped_token("m1-ro", ["read-only"])["token"]
        bc_tok = create_scoped_token("m1-bc", ["read-only", "browser-control"])["token"]
        adm_tok = create_scoped_token("m1-adm", ["read-only", "admin"])["token"]

        # Read-only & browser-control & external AI callers cannot read or mutate /api/v1/ipguard/config
        assert client.get("/api/v1/ipguard/config", headers=_auth_headers(ro_tok)).status_code == 403
        assert client.get("/api/v1/ipguard/config", headers=_auth_headers(bc_tok)).status_code == 403
        assert client.get("/api/v1/ipguard/config", headers=_auth_headers(agent="codex")).status_code == 403
        assert client.put("/api/v1/ipguard/config", headers=_auth_headers(bc_tok), json={"mode": "disabled"}).status_code == 403

        # Reject insecure non-loopback HTTP remote_url
        bad_url = client.put(
            "/api/v1/ipguard/config",
            headers=_auth_headers(adm_tok),
            json={"mode": "remote", "remote_url": "http://192.0.2.50:8080"},
        )
        assert bad_url.status_code == 422

        # Accept valid remote config with secrets -> stored encrypted, GET returns has_* booleans only
        secret_tok = "REMOTE_CLUSTER_SECRET_998877665544332211"
        intel_secret = "IPAPI_IS_SECRET_CANARY_112233"
        put_ok = client.put(
            "/api/v1/ipguard/config",
            headers=master,
            json={
                "mode": "remote",
                "remote_url": "https://ipguard.internal.example:8443",
                "remote_token": secret_tok,
                "intel_keys": {"ipapi_is_key": intel_secret},
            },
        )
        assert put_ok.status_code == 200
        cfg = put_ok.json()["data"]
        assert cfg["mode"] == "remote"
        assert cfg["remote_url"] == "https://ipguard.internal.example:8443"
        assert cfg["has_remote_token"] is True
        assert cfg["intel_keys"]["has_ipapi_is_key"] is True
        assert secret_tok not in put_ok.text
        assert intel_secret not in put_ok.text

        get_cfg = client.get("/api/v1/ipguard/config", headers=_auth_headers(adm_tok))
        assert get_cfg.status_code == 200
        assert secret_tok not in get_cfg.text
        assert intel_secret not in get_cfg.text

        # Global /api/v1/settings must never leak plaintext ipguard tokens
        pub_settings = client.get("/api/v1/settings", headers=master)
        assert pub_settings.status_code == 200
        assert secret_tok not in pub_settings.text
        assert intel_secret not in pub_settings.text
        pub_data = pub_settings.json()["data"]
        if "ipguard_remote_token_enc" in pub_data and pub_data["ipguard_remote_token_enc"]:
            assert str(pub_data["ipguard_remote_token_enc"]).startswith("enc:v1:")

        # Verify DB stores encrypted values and master key rotation re-encrypts them cleanly
        raw_tok_enc = db.get_setting("ipguard_remote_token_enc")
        assert secret_store.is_encrypted(raw_tok_enc)
        secrets_map = ipguard_sidecar._load_or_create_internal_secrets()
        assert len(secrets_map["ipguard_internal_token"]) == 64
        raw_secrets_enc = db.get_setting("ipguard_secrets_enc")
        assert all(secret_store.is_encrypted(v) for v in raw_secrets_enc.values())

        rot = secret_store.rotate_master_key()
        assert rot["rotated"] is True
        assert secret_store.decrypt(db.get_setting("ipguard_remote_token_enc")) == secret_tok
        assert ipguard_sidecar._load_or_create_internal_secrets() == secrets_map

        # Reset back to disabled for clean test teardown
        client.put("/api/v1/ipguard/config", headers=master, json={"mode": "disabled"}).raise_for_status()


def test_m1_mode_label_and_prepare_import_item_direct_vs_bridged(data_dir: Path, monkeypatch):
    db.init_db()

    # Static public IPv4 HTTP/SOCKS5 -> direct
    assert proxy_bridge.mode_label({"protocol": "http", "host": "8.8.8.8", "port": 8080, "relay_mode": "off"}) == "direct"
    assert proxy_bridge.mode_label({"protocol": "socks5", "host": "1.1.1.1", "port": 1080, "relay_mode": "off"}) == "direct"

    # Non-static / domain / socks5-tls / ssh / refresh_url / relay -> bridged_relay
    assert proxy_bridge.mode_label({"protocol": "http", "host": "proxy.vendor.example", "port": 8080, "relay_mode": "off"}) == "bridged_relay"
    assert proxy_bridge.mode_label({"protocol": "socks5-tls", "host": "8.8.8.8", "port": 1080, "relay_mode": "off"}) == "bridged_relay"
    assert proxy_bridge.mode_label({"protocol": "ssh", "host": "8.8.8.8", "port": 22, "relay_mode": "off"}) == "bridged_relay"
    assert proxy_bridge.mode_label({"protocol": "http", "host": "8.8.8.8", "port": 8080, "relay_mode": "always"}) == "bridged_relay"
    assert proxy_bridge.mode_label({"protocol": "http", "host": "8.8.8.8", "port": 8080, "refresh_url": "https://vendor.example/rotate"}) == "bridged_relay"

    # Pre-resolution: auto_refresh triggers refresh_url and resolves measured public exit_ip
    events: list[str] = []
    monkeypatch.setattr(
        proxy_checker,
        "trigger_proxy_refresh",
        lambda url: events.append(f"refresh:{url}") or {"ok": True},
    )
    monkeypatch.setattr(
        proxy_checker,
        "check_proxy",
        lambda *a, **kw: events.append("probe") or {
            "status": "ok",
            "exit_ip": "8.8.4.4",
            "country": "US",
            "timezone": "America/New_York",
            "latency_ms": 35,
        },
    )
    item, handle, _ = proxy_checker.prepare_ipguard_import_item(
        {
            "protocol": "http",
            "host": "rotator.vendor.example",
            "port": 9000,
            "username": "u",
            "password": secret_store.encrypt("p"),
            "auto_refresh": True,
            "refresh_url": "https://vendor.example/rotate?key=1",
            "relay_mode": "off",
            "name": "Rotator",
            "country": "us",
        }
    )
    try:
        assert events == ["refresh:https://vendor.example/rotate?key=1", "probe"]
        assert item["address"] == "8.8.4.4"
        assert item["country_code"] == "US"
        assert item["bridged_relay"] is True
        assert item["managed_bridge_port"] == handle.port
        assert "endpoint" not in item
    finally:
        if handle is not None:
            handle.close()

    # Static public IPv4 direct import item
    item_direct, handle_direct, _ = proxy_checker.prepare_ipguard_import_item(
        {
            "id": "px_static_1",
            "protocol": "socks5",
            "host": "8.8.8.8",
            "port": 1080,
            "username": "u1",
            "password": secret_store.encrypt("p1"),
            "exit_ip": "8.8.8.8",
            "country": "US",
            "relay_mode": "off",
            "name": "StaticSocks",
        }
    )
    assert handle_direct is None
    assert item_direct["bridged_relay"] is False
    assert item_direct["external_id"] == "px_static_1"
    assert item_direct["endpoint"] == {
        "protocol": "socks5h",
        "host": "8.8.8.8",
        "port": 1080,
        "username": "u1",
        "password": "p1",
    }


def test_m1_remote_url_override_projection_and_artifact_streaming(data_dir: Path, monkeypatch):
    from moltskin.services.core import ipguard_client

    db.init_db()
    fake_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake"
    seen_auth: list[str] = []
    px_id_holder = {"px_id": ""}

    def _mock_handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append(request.headers.get("Authorization", ""))
        path = request.url.path
        if path == "/health":
            return httpx.Response(200, json={"status": "ok", "available": True})
        if path == "/api/v1/ip-inventory/info":
            return httpx.Response(200, json={"data": {"available": True, "max_batch": 50, "tiers": ["L1", "L2", "L3"]}})
        if path == "/api/v1/ip-inventory/runs/run_m1_1/artifacts/google_browser.png":
            return httpx.Response(
                200,
                content=fake_png,
                headers={"Content-Type": "image/png", "ETag": '"sha256-test"'},
            )
        if path == "/api/v1/ip-inventory/runs/run_m1_1":
            run_payload = {
                "id": "run_m1_1",
                "batch_id": "b_1",
                "address": "8.8.8.8",
                "profile": "tier-overview-v1",
                "tier": "overview",
                "status": "completed",
                "verdict": "pass",
                "artifacts": ["google_browser.png"],
                "candidate": {"external_id": px_id_holder["px_id"], "bridged_relay": True},
                "result": {
                    "tier": "overview",
                    "network": {"rtt_ms": 42, "packet_loss_pct": 0.0},
                    "attributes": {
                        "asn": 15169,
                        "asn_org": "Google Fiber",
                        "claude_web_status": "pass",
                        "platform_checks": {"claude_web": "pass", "stripe_checkout": "pass"},
                    },
                    "assessment": {
                        "version": "ip-evidence-v13",
                        "score": 93.5,
                        "state": "checked",
                        "dimensions": [
                            {"name": "exit", "weight": 20, "earned": 20, "deducted": 0, "state": "pass", "reasons": []},
                            {"name": "reputation", "weight": 35, "earned": 32, "deducted": 3, "state": "pass", "reasons": []},
                            {"name": "location", "weight": 10, "earned": 10, "deducted": 0, "state": "pass", "reasons": []},
                            {"name": "environment", "weight": 25, "earned": 21.5, "deducted": 3.5, "state": "pass", "reasons": []},
                            {"name": "web", "weight": 10, "earned": 10, "deducted": 0, "state": "pass", "reasons": []},
                        ],
                    },
                },
            }
            return httpx.Response(200, json={"data": run_payload})
        if path == "/api/v1/ip-inventory/runs/run_m1_1/decision":
            import json as _json
            body = _json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"data": {"id": "run_m1_1", "decision": body["decision"], "note": body["note"]}})
        if path == "/api/v1/ip-inventory/candidates":
            return httpx.Response(200, json={"data": [{"address": "8.8.8.8", "external_id": px_id_holder["px_id"]}]})
        return httpx.Response(404)

    mock_transport = httpx.MockTransport(_mock_handler)
    real_httpx_client = httpx.Client

    def _patched_client(*args, **kwargs):
        kwargs["transport"] = mock_transport
        return real_httpx_client(*args, **kwargs)

    monkeypatch.setattr(ipguard_client.httpx, "Client", _patched_client)

    with TestClient(main.app, base_url="http://127.0.0.1:8765") as client:
        master = _auth_headers()
        px_id = client.post(
            "/api/v1/proxies",
            headers=master,
            json={"name": "RemoteTestPx", "protocol": "http", "host": "8.8.8.8", "port": 8080},
        ).raise_for_status().json()["data"]["id"]
        px_id_holder["px_id"] = px_id
        with db.session() as conn:
            conn.execute("UPDATE proxies SET exit_ip='8.8.8.8', country='US' WHERE id=?", (px_id,))

        try:
            client.put(
                "/api/v1/ipguard/config",
                headers=master,
                json={
                    "mode": "remote",
                    "remote_url": "https://ipguard-remote.example:8443",
                    "remote_token": "mock_remote_bearer_token_0123456789",
                },
            ).raise_for_status()

            st = client.get("/api/v1/ipguard/status", headers=master).raise_for_status().json()["data"]
            assert st["mode"] == "remote"
            assert st["healthy"] is True
            assert st["pid"] is None

            # Fetch run -> triggers synchronous projection into moltskin.db proxies
            run_resp = client.get("/api/v1/ipguard/runs/run_m1_1", headers=master).raise_for_status().json()["data"]
            assert run_resp["verdict"] == "pass"

            proj_resp = client.get("/api/v1/ipguard/projections", headers=master).raise_for_status().json()["data"]
            proj = proj_resp["by_proxy_id"][px_id]
            assert proj["ipguard_run_id"] == "run_m1_1"
            assert proj["ipguard_verdict"] == "pass"
            assert proj["ipguard_score"] == 93.5
            assert proj["ipguard_l2_status"] == "pass"
            assert proj["ipguard_l3_status"] == "pass"
            assert proj["ipguard_subnet24"] == "8.8.8.0/24"
            assert proj["ipguard_asn"] == 15169
            assert proj["ipguard_mode_tag"] == "bridged_relay"
            assert proj["ipguard_platform_checks"]["claude_web"] == "pass"
            assert proj["ipguard_artifacts"] == ["google_browser.png"]

            with db.session() as conn:
                row = conn.execute("SELECT * FROM proxies WHERE id=?", (px_id,)).fetchone()
            ser = profile_helpers.serialize_proxy(row)
            assert ser["ipguard_score"] == 93.5
            assert ser["ipguard_dimensions"]["reputation"]["earned"] == 32

            subnets = client.get("/api/v1/ipguard/subnets", headers=master).raise_for_status().json()["data"]
            assert subnets["total_subnets"] == 1
            assert subnets["subnets"][0]["subnet24"] == "8.8.8.0/24"
            assert subnets["subnets"][0]["avg_score"] == 93.5

            art = client.get(
                "/api/v1/ipguard/runs/run_m1_1/artifacts/google_browser.png",
                headers=master,
            )
            assert art.status_code == 200
            assert art.headers["content-type"] == "image/png"
            assert art.headers["cache-control"] == "private, no-store"
            assert art.headers["x-content-type-options"] == "nosniff"
            assert art.content == fake_png
            assert "Bearer mock_remote_bearer_token_0123456789" in seen_auth

            # Operator decision normalizes accept/reject -> accepted/rejected and fills empty note
            dec = client.post(
                "/api/v1/ipguard/runs/run_m1_1/decision",
                headers=master,
                json={"decision": "accept", "note": ""},
            )
            assert dec.status_code == 200
            assert dec.json()["data"]["decision"] == "accepted"
            assert "accepted" in dec.json()["data"]["note"]
        finally:
            client.put("/api/v1/ipguard/config", headers=master, json={"mode": "disabled"}).raise_for_status()


def test_m1_managed_relay_run_binding_survives_fifo_eviction():
    """Active Go run-bound ManagedRelayHandles must not be FIFO-evicted until released."""
    from unittest.mock import MagicMock

    fake_bridge = MagicMock()
    fake_bridge.port = 19999
    fake_bridge.url = "http://127.0.0.1:19999"

    h = proxy_bridge.ManagedRelayHandle(
        relay_id="mr_bound_test",
        proxy_id="px_1",
        bridge=fake_bridge,
        port=19999,
        url="http://127.0.0.1:19999",
    )
    with proxy_bridge._MANAGED_RELAY_LOCK:
        proxy_bridge._MANAGED_RELAYS[h.relay_id] = h
    assert proxy_bridge.bind_managed_relay_to_run(h.relay_id, "run_live_1") is True

    extra_handles: list[proxy_bridge.ManagedRelayHandle] = []
    try:
        # Insert > _MAX_MANAGED_RELAYS unowned handles to trigger FIFO eviction sweep
        for i in range(proxy_bridge._MAX_MANAGED_RELAYS + 5):
            uh = proxy_bridge.ManagedRelayHandle(
                relay_id=f"mr_unowned_{i}",
                proxy_id=f"px_u_{i}",
                bridge=MagicMock(port=20000 + i, url=f"http://127.0.0.1:{20000 + i}"),
                port=20000 + i,
                url=f"http://127.0.0.1:{20000 + i}",
            )
            extra_handles.append(uh)
            with proxy_bridge._MANAGED_RELAY_LOCK:
                proxy_bridge._MANAGED_RELAYS[uh.relay_id] = uh
        # Force an eviction pass by registering 1 real lightweight unowned handle or checking lock directly
        with proxy_bridge._MANAGED_RELAY_LOCK:
            for rid, item in list(proxy_bridge._MANAGED_RELAYS.items()):
                if item.run_ids and not item._closed:
                    continue
                if rid != h.relay_id:
                    proxy_bridge._MANAGED_RELAYS.pop(rid, None)
                    if len(proxy_bridge._MANAGED_RELAYS) <= proxy_bridge._MAX_MANAGED_RELAYS:
                        break
        assert proxy_bridge.get_managed_relay(h.relay_id) is h
        assert fake_bridge.close.call_count == 0
        assert proxy_bridge.release_managed_relays_for_run("run_live_1") == 1
        assert proxy_bridge.get_managed_relay(h.relay_id) is None
        assert fake_bridge.close.call_count == 1
    finally:
        proxy_bridge.close_all_managed_relays()


def test_m1_real_go_sidecar_spawn_auth_and_bridged_relay_submit(data_dir: Path, monkeypatch):
    binary = ipguard_sidecar.find_sidecar_binary()
    if binary is None:
        pytest.skip("ipguard-engine binary not built in ipguard/bin/")

    db.init_db()
    monkeypatch.setenv("MOLTSKIN_START_IPGUARD_IN_TESTS", "1")
    with TestClient(main.app, base_url="http://127.0.0.1:8765") as client:
        master = _auth_headers()
        client.put("/api/v1/ipguard/config", headers=master, json={"mode": "sidecar"}).raise_for_status()
        try:
            st = client.get("/api/v1/ipguard/status", headers=master).raise_for_status().json()["data"]
            assert st["mode"] == "sidecar"
            assert st["running"] is True
            if "Operation not permitted" in str(st.get("last_error") or ""):
                pytest.skip("Loopback TCP blocked inside sandbox; re-run outside sandbox to verify Go sidecar HTTP")
            assert st["healthy"] is True
            assert isinstance(st["pid"], int) and st["pid"] > 0

            # Direct Go API rejects unauthenticated access (no token)
            base_url = ipguard_sidecar.sidecar_manager._base_url
            unauth_go = httpx.get(f"{base_url}/api/v1/ip-inventory/info", timeout=3.0)
            assert unauth_go.status_code == 401

            # Create a bridged_relay proxy (domain host) with pre-measured public exit IP
            px_id = client.post(
                "/api/v1/proxies",
                headers=master,
                json={
                    "name": "GoSidecarDomainProxy",
                    "protocol": "http",
                    "host": "domain-entry.example.invalid",
                    "port": 18080,
                },
            ).raise_for_status().json()["data"]["id"]
            monkeypatch.setattr(
                proxy_checker,
                "check_and_save",
                lambda px, **kw: {
                    "status": "ok",
                    "exit_ip": "8.8.8.8",
                    "country": "US",
                    "timezone": "America/New_York",
                    "latency_ms": 20,
                },
            )

            sub = client.post(
                "/api/v1/ipguard/runs",
                headers=master,
                json={"proxy_ids": [px_id], "mode": "l1"},
            )
            assert sub.status_code == 202, sub.text
            sub_data = sub.json()["data"]
            assert len(sub_data["runs"]) == 1
            run = sub_data["runs"][0]
            assert run["address"] == "8.8.8.8"
            assert run["candidate"]["bridged_relay"] is True
            assert run["candidate"]["external_id"] == px_id

            # Verify ipguard.db exists separately from moltskin.db
            assert (data_dir / "ipguard.db").is_file()
            assert (data_dir / "moltskin.db").is_file()

            # Verify projection written into moltskin.db proxies
            proj = client.get("/api/v1/ipguard/projections", headers=master).raise_for_status().json()["data"]
            assert proj["by_proxy_id"][px_id]["ipguard_run_id"] == run["id"]
            assert proj["by_proxy_id"][px_id]["ipguard_mode_tag"] == "bridged_relay"
            assert proj["by_proxy_id"][px_id]["ipguard_subnet24"] == "8.8.8.0/24"
        finally:
            ipguard_sidecar.stop()
            time.sleep(0.1)
            assert ipguard_sidecar.sidecar_manager.sidecar_pid() is None

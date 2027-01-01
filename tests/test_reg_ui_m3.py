"""Playwright UI tests for Milestone 3 AI Registration Center (#page-registration)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient
from playwright.sync_api import expect, sync_playwright


def _resolve_browser_executable(pw) -> str | None:
    if os.getenv("MOLTSKIN_TEST_NATIVE_BROWSERS") == "1":
        from chromium.native import default_binary, probe
        return str(probe(default_binary())[0])
    default_exe = pw.chromium.executable_path
    if default_exe and os.path.exists(default_exe):
        return default_exe
    for pat in (
        "Library/Caches/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell",
        ".cache/ms-playwright/chromium_headless_shell-*/chrome-headless-shell-*/chrome-headless-shell",
    ):
        matches = sorted(Path.home().glob(pat))
        if matches and matches[-1].exists():
            return str(matches[-1])
    for candidate in (
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        shutil.which("google-chrome"),
    ):
        if candidate and os.path.exists(candidate):
            return str(candidate)
    return None


@pytest.fixture
def reg_panel(data_dir, monkeypatch):
    from moltskin.services.core.main import app

    store = {
        "emails": [
            {
                "id": "em_1",
                "email": "seed@example.com",
                "provider": "imap",
                "imap_host": "imap.example.com",
                "imap_port": 993,
                "email_profile_id": None,
                "status": "available",
                "bound_profile_id": "",
                "bound_platform": "",
                "has_password": True,
                "has_oauth": False,
                "notes": "",
                "created_at": "2026-12-31T10:00:00Z",
            }
        ],
        "phones": [
            {
                "id": "ph_1",
                "phone": "+14155550100",
                "country_code": "US",
                "provider_type": "webhook",
                "provider_ref": "pool-us-01",
                "status": "available",
                "bound_profile_id": "",
                "bound_platform": "",
                "created_at": "2026-12-31T10:00:00Z",
            }
        ],
        "personas": [
            {
                "id": "ps_1",
                "first_name": "Elena",
                "last_name": "Vance",
                "full_name": "Elena Vance",
                "username_candidates": ["elenavance91", "evance_us"],
                "country_code": "US",
                "locale": "en-US",
                "timezone": "America/New_York",
                "birth_date": "1994-05-12",
                "gender": "female",
                "status": "available",
            }
        ],
        "tasks": [
            {
                "id": "rt_1",
                "name": "Initial Claude Batch",
                "platform": "claude",
                "template_key": "claude_signup",
                "target_count": 3,
                "succeeded_count": 1,
                "failed_count": 0,
                "max_concurrency": 2,
                "auto_retry_clean_ip": True,
                "takeover_timeout_sec": 300,
                "status": "running",
            }
        ],
        "attempts": [
            {
                "id": "ra_1",
                "task_id": "rt_1",
                "profile_id": "pf_reg_live_1",
                "platform": "claude",
                "exit_ip": "198.51.100.42",
                "status": "awaiting_takeover",
                "current_step": "verify_turnstile",
                "attribution_code": "",
                "error_message": "",
            }
        ],
        "takeovers": [
            {
                "id": "tk_1",
                "attempt_id": "ra_1",
                "task_id": "rt_1",
                "profile_id": "pf_reg_live_1",
                "platform": "claude",
                "exit_ip": "198.51.100.42",
                "challenge_kind": "Turnstile",
                "reason": "Cloudflare Turnstile verification required",
                "screenshot_path": "",
                "status": "pending",
                "expires_at": "2026-12-31T12:00:00Z",
                "created_at": "2026-12-31T11:00:00Z",
            },
            {
                "id": "tk_2",
                "attempt_id": "ra_2",
                "task_id": "rt_1",
                "profile_id": "pf_reg_live_1",
                "platform": "claude",
                "exit_ip": "198.51.100.43",
                "challenge_kind": "Arkose",
                "reason": "Arkose puzzle challenge",
                "screenshot_path": "",
                "status": "pending",
                "expires_at": "2026-12-31T12:05:00Z",
                "created_at": "2026-12-31T11:02:00Z",
            },
        ],
        "templates": [
            {
                "key": "claude_signup",
                "label": "Claude Web Signup",
                "platform": "claude",
                "vertical": "ai",
                "start_url": "https://claude.ai/login",
                "is_builtin": True,
                "steps": [{"action": "navigate", "url": "https://claude.ai/login"}],
            }
        ],
        "profiles": [
            {
                "id": "pf_reg_live_1",
                "name": "Reg-Claude-42",
                "status": "running",
                "engine": "chromium",
                "group_id": None,
                "proxy_id": None,
                "remark": "",
                "tags": [],
                "modules": [],
                "created_at": "2026-12-31T10:59:00Z",
            }
        ],
    }

    with TestClient(app) as server, sync_playwright() as pw:
        exe = _resolve_browser_executable(pw)
        if not exe:
            pytest.skip("No Chromium/Chrome executable available for Playwright UI test")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: data_dir))
        browser = pw.chromium.launch(executable_path=exe)
        page = browser.new_page(viewport={"width": 1360, "height": 860})

        console_errors: list[str] = []
        page_errors: list[str] = []
        csp_violations: list[dict] = []
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda err: page_errors.append(str(err)))
        page.add_init_script(
            """() => {
                window.__cspViolations = [];
                document.addEventListener("securitypolicyviolation", (e) => {
                    window.__cspViolations.push({
                        violatedDirective: e.violatedDirective,
                        blockedURI: e.blockedURI,
                    });
                });
            }"""
        )

        def handle_reg_api(route):
            req = route.request
            parsed = urlsplit(req.url)
            path = parsed.path
            method = req.method.upper()
            body = req.post_data_json if req.post_data else {}

            if path == "/api/v1/registration/emails":
                if method == "GET":
                    return route.fulfill(json={"data": {"items": store["emails"]}})
                if method == "POST":
                    lines = [ln.strip() for ln in str(body.get("lines") or "").splitlines() if ln.strip()]
                    added = []
                    for idx, ln in enumerate(lines, start=len(store["emails"]) + 1):
                        parts = ln.split("|")
                        item = {
                            "id": f"em_{idx}",
                            "email": parts[0],
                            "provider": body.get("default_provider", "imap"),
                            "imap_host": parts[2] if len(parts) > 2 else body.get("default_imap_host", ""),
                            "imap_port": int(parts[3]) if len(parts) > 3 and parts[3] else int(body.get("default_imap_port", 993)),
                            "email_profile_id": None,
                            "status": "available",
                            "bound_profile_id": "",
                            "bound_platform": "",
                            "has_password": len(parts) > 1 and bool(parts[1]),
                            "has_oauth": len(parts) > 4 and bool(parts[4]),
                            "notes": "",
                            "created_at": "2026-12-31T11:05:00Z",
                        }
                        store["emails"].append(item)
                        added.append(item)
                    return route.fulfill(json={"data": {"items": added, "imported_count": len(added)}})

            if path.startswith("/api/v1/registration/emails/") and method == "DELETE":
                eid = path.rsplit("/", 1)[-1]
                store["emails"] = [x for x in store["emails"] if x["id"] != eid]
                return route.fulfill(json={"data": {"deleted": True}})

            if path == "/api/v1/registration/phones":
                if method == "GET":
                    return route.fulfill(json={"data": {"items": store["phones"]}})
                if method == "POST":
                    lines = [ln.strip() for ln in str(body.get("lines") or "").splitlines() if ln.strip()]
                    added = []
                    for idx, ln in enumerate(lines, start=len(store["phones"]) + 1):
                        parts = ln.split("|")
                        item = {
                            "id": f"ph_{idx}",
                            "phone": parts[0],
                            "country_code": parts[1] if len(parts) > 1 else body.get("default_country_code", "US"),
                            "provider_type": parts[2] if len(parts) > 2 else body.get("default_provider_type", "webhook"),
                            "provider_ref": parts[3] if len(parts) > 3 else body.get("default_provider_ref", ""),
                            "status": "available",
                            "bound_profile_id": "",
                            "bound_platform": "",
                            "created_at": "2026-12-31T11:05:00Z",
                        }
                        store["phones"].append(item)
                        added.append(item)
                    return route.fulfill(json={"data": {"items": added, "imported_count": len(added)}})

            if path.startswith("/api/v1/registration/phones/") and method == "DELETE":
                pid = path.rsplit("/", 1)[-1]
                store["phones"] = [x for x in store["phones"] if x["id"] != pid]
                return route.fulfill(json={"data": {"deleted": True}})

            if path == "/api/v1/registration/personas" and method == "GET":
                return route.fulfill(json={"data": {"items": store["personas"]}})

            if path == "/api/v1/registration/personas/generate" and method == "POST":
                cc = str(body.get("country_code") or "US").upper()
                cnt = int(body.get("count") or 1)
                added = []
                for i in range(cnt):
                    p = {
                        "id": f"ps_gen_{len(store['personas']) + 1}",
                        "first_name": "Kenji" if cc == "JP" else "Liam",
                        "last_name": "Sato" if cc == "JP" else "Mercer",
                        "full_name": ("Kenji Sato" if cc == "JP" else "Liam Mercer") + f" {i + 1}",
                        "username_candidates": [f"user_{cc.lower()}_{i + 1}"],
                        "country_code": cc,
                        "locale": "ja-JP" if cc == "JP" else "en-US",
                        "timezone": "Asia/Tokyo" if cc == "JP" else "America/New_York",
                        "birth_date": "1993-08-20",
                        "gender": "male",
                        "status": "available",
                    }
                    store["personas"].append(p)
                    added.append(p)
                return route.fulfill(json={"data": {"items": added}})

            if path == "/api/v1/registration/tasks":
                if method == "GET":
                    return route.fulfill(json={"data": {"items": store["tasks"]}})
                if method == "POST":
                    t = {
                        "id": f"rt_{len(store['tasks']) + 1}",
                        "name": body.get("name", "New Task"),
                        "platform": body.get("platform", "claude"),
                        "template_key": body.get("template_key", "claude_signup"),
                        "target_count": int(body.get("target_count", 1)),
                        "succeeded_count": 0,
                        "failed_count": 0,
                        "max_concurrency": int(body.get("max_concurrency", 1)),
                        "auto_retry_clean_ip": bool(body.get("auto_retry_clean_ip", True)),
                        "takeover_timeout_sec": int(body.get("takeover_timeout_sec", 300)),
                        "status": "running",
                    }
                    store["tasks"].insert(0, t)
                    return route.fulfill(json={"data": t})

            if path.startswith("/api/v1/registration/tasks/") and method == "POST":
                parts = path.split("/")
                tid, action = parts[-2], parts[-1]
                for t in store["tasks"]:
                    if t["id"] == tid:
                        if action == "pause":
                            t["status"] = "paused"
                        elif action == "resume":
                            t["status"] = "running"
                        elif action == "cancel":
                            t["status"] = "cancelled"
                        return route.fulfill(json={"data": t})
                return route.fulfill(status=404, json={"error": {"message": "not found"}})

            if path == "/api/v1/registration/attempts" and method == "GET":
                return route.fulfill(json={"data": {"items": store["attempts"]}})

            if path == "/api/v1/registration/takeovers" and method == "GET":
                return route.fulfill(json={"data": {"items": store["takeovers"]}})

            if path.startswith("/api/v1/registration/takeovers/") and method == "POST":
                parts = path.split("/")
                tk_id, action = parts[-2], parts[-1]
                for tk in store["takeovers"]:
                    if tk["id"] == tk_id:
                        tk["status"] = "resumed" if action == "resume" else "abandoned"
                        return route.fulfill(json={"data": tk})
                return route.fulfill(status=404, json={"error": {"message": "not found"}})

            if path == "/api/v1/registration/templates":
                if method == "GET":
                    return route.fulfill(json={"data": {"items": store["templates"]}})
                if method == "POST":
                    tpl = {
                        "key": body.get("key"),
                        "label": body.get("label"),
                        "platform": body.get("platform"),
                        "vertical": body.get("vertical"),
                        "start_url": body.get("start_url", "about:blank"),
                        "is_builtin": False,
                        "steps": body.get("steps", []),
                    }
                    store["templates"].append(tpl)
                    return route.fulfill(json={"data": tpl})

            if path == "/api/v1/registration/attribution" and method == "GET":
                return route.fulfill(
                    json={
                        "data": {
                            "group_by": "supplier",
                            "summary": {
                                "total": 0,
                                "succeeded": 0,
                                "failed": 0,
                                "success_rate": 0.0,
                                "captcha_triggers": 0,
                                "captcha_rate": 0.0,
                            },
                            "groups": [],
                            "codes": [],
                        }
                    }
                )

            return route.fulfill(status=404, json={"error": {"message": f"unhandled {path}"}})

        def serve(route):
            req = route.request
            url = urlsplit(req.url)
            target = url.path + ("?" + url.query if url.query else "")
            if url.path.startswith("/api/v1/registration"):
                return handle_reg_api(route)
            if url.path == "/api/v1/profiles" and req.method == "GET":
                return route.fulfill(json={"data": {"items": store["profiles"], "total": len(store["profiles"])}})
            if url.path == "/api/v1/profiles/pf_reg_live_1/live/session" and req.method == "POST":
                return route.fulfill(
                    json={
                        "data": {
                            "ws_url": "ws://127.0.0.1:9/unused",
                            "target_id": "t1",
                            "url": "https://claude.ai/login",
                            "viewport": {"width": 1280, "height": 800},
                            "tabs": [{"target_id": "t1", "title": "Claude Login", "url": "https://claude.ai/login", "active": True}],
                        }
                    }
                )
            if url.path == "/api/v1/profiles/pf_reg_live_1/live" and req.method == "DELETE":
                return route.fulfill(json={"data": {"closed": True}})

            fwd_headers = {k: v for k, v in req.headers.items() if k.lower() not in ("host", "origin", "referer")}
            response = server.request(req.method, target, headers=fwd_headers, content=req.post_data_buffer)
            route.fulfill(status=response.status_code, headers=dict(response.headers), body=response.content)

        page.route("http://panel.test/**", serve)
        page.goto("http://panel.test/#/registration")
        page.wait_for_function("() => document.querySelector('#page-registration.active') !== null")

        yield page, store, console_errors, page_errors, csp_violations

        csp_violations.extend(page.evaluate("() => window.__cspViolations || []"))
        browser.close()
        assert not page_errors, f"Uncaught page errors: {page_errors}"
        assert not csp_violations, f"CSP violations detected: {csp_violations}"
        # Filter out expected closed-WS/network noise from the stub ws://127.0.0.1:9 endpoint
        real_console_errs = [e for e in console_errors if "127.0.0.1:9" not in e and "WebSocket" not in e]
        assert not real_console_errs, f"Console errors: {real_console_errs}"


def test_registration_center_tabs_resources_takeover_and_csp(reg_panel):
    page, store, _ce, _pe, _csp = reg_panel

    # 1. Sidebar link & takeover alert badge
    nav_link = page.locator('#sidePanel a.nav-item[data-page="registration"]')
    expect(nav_link).to_be_visible()
    expect(nav_link).to_have_attribute("href", "#/registration")
    expect(page.locator("#navRegTakeover")).to_be_visible()
    expect(page.locator("#navRegTakeover")).to_have_text("2")
    expect(page.locator("#regTakeoverTabBadge")).to_have_text("2")

    # 2. Task Queue & Batch Launch modal
    expect(page.locator("#regTabTasks")).to_be_visible()
    expect(page.locator("#regTasksRows")).to_contain_text("Initial Claude Batch")
    expect(page.locator("#regAttemptsRows")).to_contain_text("198.51.100.42")

    page.locator("#regNewTaskBtn").click()
    expect(page.locator("#regTaskModal")).to_be_visible()
    page.locator("#regTaskName").fill("US Claude Batch 02")
    page.locator("#regTaskPlatform").select_option("claude")
    page.locator("#regTaskTargetCount").fill("5")
    page.locator("#regTaskMaxConc").fill("4")
    page.locator("#regTaskSubmitBtn").click()
    page.wait_for_function("() => document.querySelector('#regTasksRows')?.textContent.includes('US Claude Batch 02')")
    expect(page.locator("#regTasksRows")).to_contain_text("US Claude Batch 02")

    # Pause -> Resume -> Cancel on newly created task rt_2
    page.locator('[data-reg-task-id="rt_2"][data-reg-task-act="pause"]').click()
    page.wait_for_function("() => document.querySelector('[data-reg-task-row=\"rt_2\"]')?.textContent.includes('已暂停')")
    page.locator('[data-reg-task-id="rt_2"][data-reg-task-act="resume"]').click()
    page.wait_for_function("() => document.querySelector('[data-reg-task-row=\"rt_2\"]')?.textContent.includes('运行中')")

    # 3. Resource Pool sub-tab (Emails, Phones, Personas)
    page.locator("#regTabBtnResources").click()
    expect(page.locator("#regTabResources")).to_be_visible()
    expect(page.locator("#regEmailRows")).to_contain_text("seed@example.com")

    page.locator("#regOpenEmailImportBtn").click()
    expect(page.locator("#regEmailImportModal")).to_be_visible()
    page.locator("#regEmailLines").fill("batch1@example.com|pass123|imap.example.com|993")
    page.locator("#regEmailImportSubmit").click()
    page.wait_for_function("() => document.querySelector('#regEmailRows')?.textContent.includes('batch1@example.com')")
    page.locator('[data-reg-del-email="em_2"]').click()
    page.wait_for_function("() => !document.querySelector('#regEmailRows')?.textContent.includes('batch1@example.com')")

    # Phones sub-pane
    page.locator('#regResSubTabs [data-reg-res="phones"]').click()
    expect(page.locator("#regPhoneRows")).to_contain_text("+14155550100")
    page.locator("#regOpenPhoneImportBtn").click()
    expect(page.locator("#regPhoneImportModal")).to_be_visible()
    page.locator("#regPhoneLines").fill("+14155550199|US|webhook|pool-us-02")
    page.locator("#regPhoneImportSubmit").click()
    page.wait_for_function("() => document.querySelector('#regPhoneRows')?.textContent.includes('+14155550199')")

    # Personas sub-pane
    page.locator('#regResSubTabs [data-reg-res="personas"]').click()
    expect(page.locator("#regPersonaRows")).to_contain_text("Elena Vance")
    page.locator("#regPersonaCountry").select_option("JP")
    page.locator("#regPersonaCount").fill("1")
    page.locator("#regPersonaGenBtn").click()
    page.wait_for_function("() => document.querySelector('#regPersonaRows')?.textContent.includes('Kenji Sato')")

    # 4. SOP Templates sub-tab
    page.locator("#regTabBtnTemplates").click()
    expect(page.locator("#regTabTemplates")).to_be_visible()
    expect(page.locator("#regTemplatesList")).to_contain_text("Claude Web Signup")
    page.locator("#regOpenTemplateModalBtn").click()
    expect(page.locator("#regTemplateModal")).to_be_visible()
    page.locator("#regTplKey").fill("custom_demo_v1")
    page.locator("#regTplName").fill("Custom Demo Flow")
    page.locator("#regTplSubmitBtn").click()
    page.wait_for_function("() => document.querySelector('#regTemplatesList')?.textContent.includes('Custom Demo Flow')")

    # 5. Attribution placeholder sub-tab (#regAttributionPanel mount for M4)
    page.locator("#regTabBtnAttribution").click()
    expect(page.locator("#regTabAttribution")).to_be_visible()
    expect(page.locator("#regAttributionPanel")).to_be_visible()

    # 6. Live View Takeover Queue sub-tab + Takeover -> openLiveViewport + Resume + Abandon
    page.locator("#regTabBtnTakeovers").click()
    expect(page.locator("#regTabTakeovers")).to_be_visible()
    expect(page.locator("#regTakeoversList")).to_contain_text("Turnstile")

    # Click "接管窗口" -> opens #liveViewMask with #liveViewCanvas (never duplicated)
    page.evaluate("""() => {
        window.__openedLivePid = null;
        const origOpen = window.openLiveViewport;
        window.openLiveViewport = function(pid) {
            window.__openedLivePid = pid;
            return origOpen.apply(this, arguments);
        };
    }""")
    page.locator('[data-reg-takeover-id="tk_1"] [data-reg-takeover-open="pf_reg_live_1"]').click()
    page.wait_for_function("() => window.__openedLivePid === 'pf_reg_live_1' && document.querySelector('#liveViewMask')?.open === true")
    expect(page.locator("#liveViewMask")).to_be_visible()
    assert page.locator("#liveViewCanvas").count() == 1
    page.locator("#liveViewCloseBtn").click()
    page.wait_for_function("() => !document.querySelector('#liveViewMask')?.open")

    # Resume tk_1 ("交还 AI 继续") -> pending badge drops from 2 to 1
    page.locator('[data-reg-takeover-resume="tk_1"]').click()
    page.wait_for_function("() => document.querySelector('#navRegTakeover')?.textContent === '1'")
    expect(page.locator("#regTakeoverTabBadge")).to_have_text("1")

    # Abandon tk_2 ("放弃并换 IP 重试") -> pending badge drops to 0 (hidden)
    page.locator('[data-reg-takeover-abandon="tk_2"]').click()
    page.wait_for_function("() => document.querySelector('#navRegTakeover')?.hidden === true")

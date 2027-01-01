"""Playwright UI tests for Milestone 4 Attribution Dashboard (#regAttributionPanel)."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
from urllib.parse import parse_qs, urlsplit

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
def attr_panel(data_dir, monkeypatch):
    from moltskin.services.core.main import app

    requested_groups: list[str] = []
    export_requests: list[dict] = []

    datasets = {
        "supplier": {
            "group_by": "supplier",
            "summary": {
                "total_attempts": 20,
                "succeeded": 15,
                "failed": 5,
                "success_rate": 75.0,
                "captcha_triggers": 3,
                "captcha_rate": 15.0,
            },
            "groups": [
                {
                    "key": "Oxylabs-US",
                    "total_attempts": 12,
                    "succeeded": 10,
                    "failed": 2,
                    "success_rate": 83.3,
                    "captcha_triggers": 1,
                    "captcha_rate": 8.3,
                    "top_codes": [{"attribution_code": "SUCCESS", "count": 10}, {"attribution_code": "CAPTCHA_CLOUDFLARE", "count": 1}],
                },
                {
                    "key": "BrightData-JP",
                    "total_attempts": 8,
                    "succeeded": 5,
                    "failed": 3,
                    "success_rate": 62.5,
                    "captcha_triggers": 2,
                    "captcha_rate": 25.0,
                    "top_codes": [{"attribution_code": "CAPTCHA_ARKOSE", "count": 2}],
                },
            ],
            "codes": [
                {"attribution_code": "SUCCESS", "count": 15},
                {"attribution_code": "CAPTCHA_ARKOSE", "count": 2},
                {"attribution_code": "CAPTCHA_CLOUDFLARE", "count": 1},
                {"attribution_code": "PRE_TARGET_PROXY_FAIL", "count": 2},
            ],
        },
        "subnet24": {
            "group_by": "subnet24",
            "summary": {
                "total_attempts": 20,
                "succeeded": 15,
                "failed": 5,
                "success_rate": 0.75,
                "captcha_triggers": 3,
                "captcha_rate": 0.15,
            },
            "rows": [
                {
                    "key": "198.51.100.0/24",
                    "total_attempts": 12,
                    "succeeded": 10,
                    "failed": 2,
                    "success_rate": 0.833,
                    "captcha_triggers": 1,
                    "captcha_rate": 0.083,
                    "top_codes": ["SUCCESS"],
                }
            ],
            "codes": [{"attribution_code": "SUCCESS", "count": 15}],
        },
        "asn": {
            "group_by": "asn",
            "summary": {
                "total_attempts": 20,
                "succeeded": 15,
                "failed": 5,
                "success_rate": 75.0,
                "captcha_triggers": 3,
                "captcha_rate": 15.0,
            },
            "items": [
                {
                    "key": "AS15169",
                    "total_attempts": 20,
                    "succeeded": 15,
                    "failed": 5,
                    "success_rate": 75.0,
                    "captcha_triggers": 3,
                    "captcha_rate": 15.0,
                    "top_codes": ["SUCCESS"],
                }
            ],
            "codes": [{"attribution_code": "SUCCESS", "count": 15}],
        },
    }

    with TestClient(app) as server, sync_playwright() as pw:
        exe = _resolve_browser_executable(pw)
        if not exe:
            pytest.skip("No Chromium/Chrome executable available for Playwright UI test")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: data_dir))
        browser = pw.chromium.launch(executable_path=exe)
        page = browser.new_page(viewport={"width": 1360, "height": 860}, accept_downloads=True)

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

        def serve(route):
            req = route.request
            url = urlsplit(req.url)
            target = url.path + ("?" + url.query if url.query else "")
            if url.path == "/api/v1/registration/attribution":
                qs = parse_qs(url.query)
                gb = (qs.get("group_by") or ["supplier"])[0]
                requested_groups.append(gb)
                data = datasets.get(gb, datasets["supplier"])
                return route.fulfill(json={"data": {**data, "group_by": gb}})
            if url.path == "/api/v1/registration/attribution/export.csv":
                export_requests.append({
                    "url": req.url,
                    "auth": req.headers.get("authorization", ""),
                })
                return route.fulfill(
                    status=200,
                    headers={
                        "Content-Type": "text/csv; charset=utf-8",
                        "Content-Disposition": 'attachment; filename="registration-attribution.csv"',
                    },
                    body="group,total,succeeded,failed\nOxylabs-US,12,10,2\n",
                )
            if url.path.startswith("/api/v1/registration/"):
                return route.fulfill(json={"data": {"items": []}})

            fwd_headers = {k: v for k, v in req.headers.items() if k.lower() not in ("host", "origin", "referer")}
            response = server.request(req.method, target, headers=fwd_headers, content=req.post_data_buffer)
            route.fulfill(status=response.status_code, headers=dict(response.headers), body=response.content)

        page.route("http://panel.test/**", serve)
        page.goto("http://panel.test/#/registration")
        page.wait_for_function("() => document.querySelector('#page-registration.active') !== null")

        yield page, requested_groups, export_requests, console_errors, page_errors, csp_violations

        csp_violations.extend(page.evaluate("() => window.__cspViolations || []"))
        browser.close()
        assert not page_errors, f"Uncaught page errors: {page_errors}"
        assert not csp_violations, f"CSP violations detected: {csp_violations}"
        assert not console_errors, f"Console errors: {console_errors}"


def test_attribution_dashboard_dimensions_aliases_and_csv_export(attr_panel):
    page, requested_groups, export_requests, _ce, _pe, _csp = attr_panel

    # Switch to Attribution Dashboard sub-tab
    page.locator("#regTabBtnAttribution").click()
    page.wait_for_function("() => document.querySelector('#regAttrGroupsRows')?.textContent.includes('Oxylabs-US')")

    expect(page.locator("#regAttrTotalVal")).to_have_text("20")
    expect(page.locator("#regAttrSuccessRateVal")).to_have_text("75%")
    expect(page.locator("#regAttrCaptchaVal")).to_have_text("3")
    expect(page.locator("#regAttrGroupCountVal")).to_have_text("2")
    expect(page.locator("#regAttrGroupsRows")).to_contain_text("BrightData-JP")
    expect(page.locator("#regAttrCodesRows")).to_contain_text("CAPTCHA_ARKOSE")

    # Switch to /24 subnet dimension (tests `rows` alias + 0..1 fractional rates)
    page.locator('[data-reg-attr-group="subnet24"]').click()
    page.wait_for_function("() => document.querySelector('#regAttrGroupsRows')?.textContent.includes('198.51.100.0/24')")
    expect(page.locator("#regAttrSuccessRateVal")).to_have_text("75%")
    expect(page.locator("#regAttrGroupsRows")).to_contain_text("83.3%")

    # Switch to ASN dimension (tests `items` alias)
    page.locator('[data-reg-attr-group="asn"]').click()
    page.wait_for_function("() => document.querySelector('#regAttrGroupsRows')?.textContent.includes('AS15169')")
    assert requested_groups[:3] == ["supplier", "subnet24", "asn"]

    # Export CSV with Bearer auth header and zero token in URL
    with page.expect_download() as dl_info:
        page.locator("#regAttrExportBtn").click()
    download = dl_info.value
    assert download.suggested_filename.endswith(".csv")
    assert len(export_requests) == 1
    assert export_requests[0]["auth"].startswith("Bearer ")
    assert "token" not in export_requests[0]["url"].lower()

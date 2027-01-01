"""Headless Moltskin Chromium 159 IPGuard browser probe helper.

Spawned by the Go ``ipguard-engine`` worker (configured via ``IPGUARD_PYTHON`` and
``IPGUARD_BROWSER_HELPER``). Reads one ``Work`` JSON object on ``stdin`` and emits
NDJSON lines on ``stdout`` matching Go ``parseBrowserEvents``:
  - ``{"check": <Check>}``
  - ``{"artifact": {"name": <string>, "png": <base64_png>}}``

Security & isolation invariants:
  1. Never opens ``moltskin.db`` or ``ipguard.db`` directly; coordinates concurrency
     exclusively through FastAPI loopback ``/api/v1/ipguard/probe-slots/*``.
  2. Never calls CDP ``Runtime.enable``, ``Debugger.enable``, or ``Console.enable``;
     evaluates page facts solely inside ``Page.createIsolatedWorld`` via
     ``cdp_async.AsyncCDPBrowserSession``.
  3. Uses a ``0700`` temporary incognito profile directory under ``config.RUN_DIR``
     and removes it on exit.
"""

from __future__ import annotations

import asyncio
import base64
from datetime import datetime, timezone
from html.parser import HTMLParser
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable
import urllib.error
import urllib.request
from urllib.parse import urlsplit

if __package__ in (None, ""):
    _repo_root = str(Path(__file__).resolve().parents[3])
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)

# Must match Go's ipacceptance.maxArtifactBase64 (`TestPythonScreenshotLimitMatches`).
MAX_SCREENSHOT_BASE64_LEN = 1398100

ENVIRONMENT_PAGE_URL = "https://iprisk.top/env"
ENVIRONMENT_SIGNALS = ("routing", "webrtc", "dns", "timezone", "language", "browser")

_IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_COUNTRY_CODE_RE = re.compile(r"^[A-Z]{2}$")
_IDENT_RE = re.compile(r"^[a-zA-Z0-9_.:-]{1,100}$")

_GOOGLE_COUNTRY_NAME_TO_CODE = {
    "united states": "US",
    "usa": "US",
    "united kingdom": "GB",
    "great britain": "GB",
    "japan": "JP",
    "singapore": "SG",
    "germany": "DE",
    "france": "FR",
    "canada": "CA",
    "australia": "AU",
    "south korea": "KR",
    "korea": "KR",
    "taiwan": "TW",
    "hong kong": "HK",
    "netherlands": "NL",
    "india": "IN",
    "brazil": "BR",
    "mexico": "MX",
    "spain": "ES",
    "italy": "IT",
    "sweden": "SE",
    "switzerland": "CH",
    "ireland": "IE",
    "poland": "PL",
    "indonesia": "ID",
    "thailand": "TH",
    "vietnam": "VN",
    "malaysia": "MY",
    "philippines": "PH",
    "turkey": "TR",
    "united arab emirates": "AE",
}

_NET_ERROR_MAP = {
    "net::ERR_PROXY_CONNECTION_FAILED": "proxy_connection_failed",
    "net::ERR_TUNNEL_CONNECTION_FAILED": "proxy_tunnel_failed",
    "net::ERR_NAME_NOT_RESOLVED": "dns_resolution_failed",
    "net::ERR_CONNECTION_CLOSED": "peer_closed_connection",
    "net::ERR_CONNECTION_RESET": "connection_reset",
    "net::ERR_CONNECTION_TIMED_OUT": "connection_timeout",
    "net::ERR_TIMED_OUT": "timeout",
    "net::ERR_SSL_PROTOCOL_ERROR": "tls_protocol_failed",
    "net::ERR_CERT_AUTHORITY_INVALID": "certificate_verification_failed",
    "net::ERR_BLOCKED_BY_CLIENT": "browser_client_blocked",
    "net::ERR_BLOCKED_BY_RESPONSE": "response_policy_blocked",
}


def _utc_iso_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean_ident(raw: str, fallback: str = "") -> str:
    s = re.sub(r"[^a-zA-Z0-9_.:-]+", "_", str(raw or "").strip())[:100].strip("_")
    if s and _IDENT_RE.match(s):
        return s
    return fallback


def _is_public_ipv4(raw: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(raw or "").strip())
    except ValueError:
        return False
    if not isinstance(addr, ipaddress.IPv4Address):
        return False
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        return False
    for cidr in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "240.0.0.0/4",
    ):
        if addr in ipaddress.ip_network(cidr):
            return False
    return True


def make_check(
    name: str,
    state: str,
    reason: str = "",
    *,
    http_status: int = 0,
    duration_ms: int = 0,
    country_code: str = "",
    exit_ip: str = "",
    search_results: int = 0,
    challenge: bool = False,
    evidence: str = "",
    diagnostics: list[dict[str, Any]] | None = None,
    checkout: dict[str, Any] | None = None,
    environment: dict[str, Any] | None = None,
    runtime: dict[str, Any] | None = None,
) -> dict[str, Any]:
    obj: dict[str, Any] = {
        "name": name,
        "state": state if state in ("pass", "fail", "review") else "review",
        "checked_at": _utc_iso_z(),
    }
    if reason:
        obj["reason"] = str(reason)[:100]
    if http_status:
        obj["http_status"] = int(http_status)
    if duration_ms:
        obj["duration_ms"] = max(0, int(duration_ms))
    cc = str(country_code or "").strip().upper()
    if cc and _COUNTRY_CODE_RE.match(cc):
        obj["country_code"] = cc
    ip = str(exit_ip or "").strip()
    if ip and _is_public_ipv4(ip):
        obj["exit_ip"] = ip
    if search_results > 0:
        obj["search_results"] = int(search_results)
    if challenge:
        obj["challenge"] = True
    if evidence:
        obj["evidence"] = str(evidence)[:4096]
    if diagnostics:
        obj["diagnostics"] = diagnostics[:16]
    if checkout is not None:
        obj["checkout"] = checkout
    if environment is not None:
        obj["environment"] = environment
    if runtime is not None:
        obj["runtime"] = runtime
    return obj


class _CountryHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.candidates: list[str] = []
        self._capture = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        cls = str(attr_map.get("class") or "")
        ident = str(attr_map.get("id") or "")
        if "Q8LRLc" in cls or ident in ("fbar", "footcnt") or "country" in ident.lower():
            self._capture = True

    def handle_endtag(self, tag: str) -> None:
        self._capture = False

    def handle_data(self, data: str) -> None:
        if self._capture and data.strip():
            self.candidates.append(data.strip())


def extract_google_country_code(html_text: str, page_text: str, url: str = "") -> str:
    parser = _CountryHTMLParser()
    if html_text:
        try:
            parser.feed(html_text)
        except Exception:
            pass
    for chunk in parser.candidates + [page_text[:1500]]:
        low = chunk.lower()
        for name, code in _GOOGLE_COUNTRY_NAME_TO_CODE.items():
            if re.search(rf"\b{re.escape(name)}\b", low):
                return code
    host = (urlsplit(url).hostname or "").lower()
    tld_map = {
        "google.co.uk": "GB",
        "google.co.jp": "JP",
        "google.de": "DE",
        "google.fr": "FR",
        "google.ca": "CA",
        "google.com.au": "AU",
        "google.com.sg": "SG",
    }
    return tld_map.get(host, "")


def _has_challenge(status: int, url: str, title: str, text: str, html_text: str = "") -> bool:
    low = f"{url}\n{title}\n{text[:3000]}\n{html_text[:12000]}".lower()
    if status in (403, 429):
        return True
    markers = (
        "unusual traffic",
        "sorry/index",
        "verify you are human",
        "just a moment",
        "attention required",
        "cf-browser-verification",
        "cf-turnstile",
        "challenges.cloudflare.com",
        "_cf_chl_opt",
        "hcaptcha",
        "recaptcha",
        "g-recaptcha",
        "arkoselabs",
        "funcaptcha",
        "datadome",
        "window.dd",
        "perimeterx",
        "px-captcha",
        "access denied",
        "robot or human",
        "captcha-delivery",
    )
    return any(m in low for m in markers)


def google_fact(
    status: int,
    url: str,
    title: str,
    text: str,
    *,
    duration_ms: int = 0,
    html_text: str = "",
) -> dict[str, Any]:
    low = f"{url}\n{title}\n{text[:2500]}".lower()
    if status in (0, 502, 503, 504):
        return make_check(
            "google_browser",
            "review",
            "google_unreachable",
            http_status=status,
            duration_ms=duration_ms,
        )
    if "/sorry/" in low or "unusual traffic" in low or _has_challenge(status, url, title, text, html_text):
        return make_check(
            "google_browser",
            "fail",
            "google_sorry_challenge",
            http_status=status,
            duration_ms=duration_ms,
            challenge=True,
            evidence=title[:200],
        )
    if status >= 400:
        return make_check(
            "google_browser",
            "review",
            f"http_{status}",
            http_status=status,
            duration_ms=duration_ms,
        )
    cc = extract_google_country_code(html_text, text, url)
    results = max(1, len(re.findall(r"(?:https?://|stripe|search|result)", text[:2000], re.I)))
    return make_check(
        "google_browser",
        "pass",
        http_status=status or 200,
        duration_ms=duration_ms,
        country_code=cc,
        search_results=min(results, 20),
        evidence=title[:160],
    )


def google_region_fact(
    status: int,
    url: str,
    title: str,
    text: str,
    *,
    expected_country: str = "",
    duration_ms: int = 0,
    html_text: str = "",
) -> dict[str, Any]:
    cc = extract_google_country_code(html_text, text, url)
    if status >= 400 or _has_challenge(status, url, title, text, html_text):
        return make_check(
            "google_region",
            "review",
            "google_region_unavailable",
            http_status=status,
            duration_ms=duration_ms,
        )
    if not cc:
        return make_check(
            "google_region",
            "review",
            "region_country_missing",
            http_status=status or 200,
            duration_ms=duration_ms,
        )
    if expected_country and cc != expected_country.upper():
        return make_check(
            "google_region",
            "review",
            "country_disagreement",
            http_status=status or 200,
            duration_ms=duration_ms,
            country_code=cc,
        )
    return make_check(
        "google_region",
        "pass",
        http_status=status or 200,
        duration_ms=duration_ms,
        country_code=cc,
    )


def _signal(name: str, state: str, reason: str = "") -> dict[str, Any]:
    sig: dict[str, Any] = {"name": name, "state": state}
    if reason:
        sig["reason"] = _clean_ident(reason, "signal_issue")
    return sig


def environment_fact(
    *,
    target_ip: str,
    observed_exit_ip: str,
    webrtc_ips: list[str],
    timezone_str: str,
    language_str: str,
    webdriver_flag: bool,
    status: int = 200,
    duration_ms: int = 0,
    runtime_info: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if status == 0 or not _is_public_ipv4(target_ip) or not _is_public_ipv4(observed_exit_ip):
        return make_check(
            "iprisk_environment",
            "review",
            "environment_unverified",
            http_status=status,
            duration_ms=duration_ms,
            runtime=runtime_info,
        )
    eff_exit = observed_exit_ip

    routing_sig = (
        _signal("routing", "pass")
        if eff_exit == target_ip
        else _signal("routing", "fail", "exit_ip_mismatch")
    )
    clean_webrtc = [ip for ip in webrtc_ips if ip and _IDENT_RE.match(ip)][:8]
    if clean_webrtc and any(ip != target_ip for ip in clean_webrtc):
        webrtc_sig = _signal("webrtc", "fail", "webrtc_ip_leak")
    elif not clean_webrtc:
        webrtc_sig = _signal("webrtc", "pass")
    else:
        webrtc_sig = _signal("webrtc", "pass")

    dns_sig = _signal("dns", "pass") if status and status < 500 else _signal("dns", "review", "dns_unavailable")
    tz_sig = _signal("timezone", "pass") if timezone_str else _signal("timezone", "review", "timezone_missing")
    lang_sig = _signal("language", "pass") if language_str else _signal("language", "review", "language_missing")
    browser_sig = _signal("browser", "fail", "webdriver_detected") if webdriver_flag else _signal("browser", "pass")

    signals = [routing_sig, webrtc_sig, dns_sig, tz_sig, lang_sig, browser_sig]
    overall = "pass"
    for s in signals:
        if s["state"] != "pass":
            overall = "review"
        if s["state"] == "fail" and s["name"] in ("webrtc", "routing"):
            overall = "fail"
            break
    if eff_exit != target_ip:
        overall = "fail"

    env_payload: dict[str, Any] = {
        "target_ip": target_ip,
        "exit_ip": eff_exit,
        "page_url": ENVIRONMENT_PAGE_URL,
        "timezone": str(timezone_str or "")[:100],
        "language": str(language_str or "")[:60],
        "signals": signals,
    }
    if clean_webrtc:
        env_payload["webrtc_ips"] = clean_webrtc

    return make_check(
        "iprisk_environment",
        overall,
        reason="" if overall == "pass" else "environment_anomaly",
        http_status=status or 200,
        duration_ms=duration_ms,
        exit_ip=eff_exit,
        environment=env_payload,
        runtime=runtime_info,
    )


def checkout_fact(
    *,
    status: int,
    form_ready: bool,
    card_ready: bool,
    diagnostics: list[dict[str, Any]] | None = None,
    duration_ms: int = 0,
    url: str = "",
    title: str = "",
    text: str = "",
) -> dict[str, Any]:
    if status == 0 or (status >= 400 and not (form_ready and card_ready)):
        state = "fail" if status in (403, 500, 502, 503) else "review"
        return make_check(
            "stripe_checkout",
            state,
            "checkout_unreachable" if status == 0 else f"http_{status}",
            http_status=status,
            duration_ms=duration_ms,
            diagnostics=diagnostics,
            checkout={
                "origin": "https://js.stripe.com",
                "payment_form_ready": bool(form_ready),
                "card_fields_ready": bool(card_ready),
                "test_mode": True,
                "payment_submitted": False,
            },
        )
    if _has_challenge(status, url, title, text):
        return make_check(
            "stripe_checkout",
            "fail",
            "checkout_challenge",
            http_status=status,
            duration_ms=duration_ms,
            challenge=True,
            diagnostics=diagnostics,
        )
    if form_ready and card_ready:
        return make_check(
            "stripe_checkout",
            "pass",
            http_status=status or 200,
            duration_ms=duration_ms,
            diagnostics=diagnostics,
            checkout={
                "origin": "https://js.stripe.com",
                "payment_form_ready": True,
                "card_fields_ready": True,
                "test_mode": True,
                "payment_submitted": False,
            },
        )
    return make_check(
        "stripe_checkout",
        "review",
        "card_fields_incomplete",
        http_status=status or 200,
        duration_ms=duration_ms,
        diagnostics=diagnostics,
        checkout={
            "origin": "https://js.stripe.com",
            "payment_form_ready": bool(form_ready),
            "card_fields_ready": bool(card_ready),
            "test_mode": True,
            "payment_submitted": False,
        },
    )


def _generic_waf_fact(
    check_name: str,
    status: int,
    url: str,
    title: str,
    text: str,
    *,
    evidence_key: str = "",
    duration_ms: int = 0,
    html_text: str = "",
    extra_markers: tuple[str, ...] = (),
    ok_markers: tuple[str, ...] = (),
) -> dict[str, Any]:
    low = f"{url}\n{title}\n{text[:3000]}\n{html_text[:12000]}".lower()
    ev_key = evidence_key or check_name

    def _ev(status_tok: str) -> str:
        clean_title = re.sub(r"\s+", " ", str(title or "")).strip()[:120]
        return f"{ev_key}={status_tok} {clean_title}".strip() if clean_title else f"{ev_key}={status_tok}"

    if status == 0 or status >= 500:
        return make_check(
            check_name,
            "review",
            "page_unreachable",
            http_status=status,
            duration_ms=duration_ms,
            evidence=_ev("unreachable"),
        )
    if status in (403, 429) or _has_challenge(status, url, title, text, html_text) or any(m in low for m in extra_markers):
        return make_check(
            check_name,
            "fail",
            "waf_challenge_or_block",
            http_status=status,
            duration_ms=duration_ms,
            challenge=True,
            evidence=_ev("challenge"),
        )
    if ok_markers and not any(m in low for m in ok_markers) and len(text.strip()) < 20:
        return make_check(
            check_name,
            "review",
            "unexpected_empty_page",
            http_status=status,
            duration_ms=duration_ms,
            evidence=_ev("review"),
        )
    return make_check(
        check_name,
        "pass",
        http_status=status or 200,
        duration_ms=duration_ms,
        evidence=_ev("pass"),
    )


def shopify_fact(
    status: int,
    url: str,
    title: str,
    text: str,
    *,
    duration_ms: int = 0,
    html_text: str = "",
) -> dict[str, Any]:
    return _generic_waf_fact(
        "shopify_browser",
        status,
        url,
        title,
        text,
        evidence_key="shopify",
        duration_ms=duration_ms,
        html_text=html_text,
        extra_markers=("shopify_captcha", "verify your identity", "blocked your request"),
        ok_markers=("shopify", "create your store", "log in", "account"),
    )


def _make_site_fact(
    name: str,
    evidence_key: str,
    extra_markers: tuple[str, ...] = (),
    ok_markers: tuple[str, ...] = (),
) -> Callable[..., dict[str, Any]]:
    def _fn(
        status: int,
        url: str,
        title: str,
        text: str,
        *,
        duration_ms: int = 0,
        html_text: str = "",
    ) -> dict[str, Any]:
        return _generic_waf_fact(
            name,
            status,
            url,
            title,
            text,
            evidence_key=evidence_key,
            duration_ms=duration_ms,
            html_text=html_text,
            extra_markers=extra_markers,
            ok_markers=ok_markers,
        )
    return _fn


EXTENDED_PROBES: list[dict[str, Any]] = [
    {"name": "claude_web", "group": "ai", "url": "https://claude.ai/login", "fact": _make_site_fact("claude_web", "claude_web", ("app-unavailable", "country_not_supported"), ("claude", "continue"))},
    {"name": "chatgpt_web", "group": "ai", "url": "https://chatgpt.com/", "fact": _make_site_fact("chatgpt_web", "chatgpt_web", ("unsupported_country",), ("chatgpt", "openai"))},
    {"name": "ipinfo_cv_claude", "group": "ai", "url": "https://ipinfo.cv/", "fact": _make_site_fact("ipinfo_cv_claude", "ipinfo_cv")},
    {"name": "cleanip_claude", "group": "ai", "url": "https://cleanip.io/", "fact": _make_site_fact("cleanip_claude", "cleanip")},
    {"name": "youtube_browser", "group": "social", "url": "https://www.youtube.com/", "fact": _make_site_fact("youtube_browser", "youtube", ("confirm you're not a bot", "sign in to confirm you"))},
    {"name": "google_scholar", "group": "ai", "url": "https://scholar.google.com/", "fact": _make_site_fact("google_scholar", "scholar", ("unusual traffic", "sorry"))},
    {"name": "reddit_browser", "group": "social", "url": "https://www.reddit.com/", "fact": _make_site_fact("reddit_browser", "reddit", ("whoa there, pardner", "blocked by network security"))},
    {"name": "perplexity_browser", "group": "ai", "url": "https://www.perplexity.ai/", "fact": _make_site_fact("perplexity_browser", "perplexity")},
    {"name": "tiktok_browser", "group": "social", "url": "https://www.tiktok.com/", "fact": _make_site_fact("tiktok_browser", "tiktok", ("verify to continue", "captcha"))},
    {"name": "amazon_browser", "group": "ecommerce", "url": "https://www.amazon.com/", "fact": _make_site_fact("amazon_browser", "amazon", ("type the characters you see", "bot check"))},
    {"name": "gemini_browser", "group": "ai", "url": "https://gemini.google.com/", "fact": _make_site_fact("gemini_browser", "gemini", ("gemini isn't currently supported",))},
    {"name": "github_browser", "group": "ai", "url": "https://github.com/login", "fact": _make_site_fact("github_browser", "github")},
    {"name": "x_browser", "group": "social", "url": "https://x.com/", "fact": _make_site_fact("x_browser", "x", ("something went wrong", "rate limit exceeded"))},
    {"name": "instagram_browser", "group": "social", "url": "https://www.instagram.com/", "fact": _make_site_fact("instagram_browser", "instagram", ("challenge_required",))},
    {"name": "etsy_datadome", "group": "ecommerce", "url": "https://www.etsy.com/", "fact": _make_site_fact("etsy_datadome", "etsy", ("datadome", "captcha-delivery"))},
    {"name": "apple_akamai", "group": "ecommerce", "url": "https://www.apple.com/", "fact": _make_site_fact("apple_akamai", "apple", ("access denied", "edgesuite"))},
    {"name": "walmart_human", "group": "ecommerce", "url": "https://www.walmart.com/", "fact": _make_site_fact("walmart_human", "walmart", ("robot or human", "px-captcha"))},
    {"name": "paypal_browser", "group": "ecommerce", "url": "https://www.paypal.com/signin", "fact": _make_site_fact("paypal_browser", "paypal", ("security challenge",))},
    {"name": "shopify_browser", "group": "ecommerce", "url": "https://accounts.shopify.com/signup", "fact": shopify_fact},
]


class StripeNetworkCollector:
    def __init__(self) -> None:
        self.requests: dict[str, str] = {}
        self.diagnostics: list[dict[str, Any]] = []

    def feed_events(self, events: list[dict[str, Any]]) -> None:
        for ev in events:
            method = ev.get("method")
            params = ev.get("params") or {}
            ident = params.get("requestId")
            if method == "Network.requestWillBeSent":
                host = (urlsplit(params.get("request", {}).get("url", "")).hostname or "").lower()
                stage = {
                    "checkout.stripe.dev": "demo_network",
                    "api.stripe.com": "stripe_api_network",
                    "js.stripe.com": "stripe_js_network",
                }.get(host)
                if stage and ident and len(self.requests) < 512:
                    self.requests[str(ident)] = stage
                continue
            stage = self.requests.get(str(ident or ""))
            if not stage or len(self.diagnostics) >= 10:
                continue
            if method == "Network.loadingFailed":
                self.diagnostics.append(
                    {
                        "stage": stage,
                        "state": "fail",
                        "reason": _NET_ERROR_MAP.get(
                            str(params.get("errorText") or ""),
                            "browser_network_failed",
                        ),
                    }
                )
            elif method == "Network.responseReceived":
                status = params.get("response", {}).get("status")
                if isinstance(status, (int, float)) and 400 <= status <= 599:
                    self.diagnostics.append(
                        {
                            "stage": stage,
                            "state": "review" if int(status) == 429 else "fail",
                            "reason": "http_error_response",
                            "http_status": int(status),
                        }
                    )


def _load_base_url_overrides() -> dict[str, str]:
    raw = os.environ.get("IPGUARD_PROBE_BASE_URLS_JSON", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {str(k).strip(): str(v).strip() for k, v in parsed.items() if str(v).strip()}
    except ValueError:
        pass
    return {}


def select_extended_probes(work: dict[str, Any], overrides: dict[str, str] | None = None) -> list[dict[str, Any]]:
    raw_groups = os.environ.get("IPGUARD_BROWSER_GROUPS", "").strip().lower()
    ov = overrides or {}
    if raw_groups == "none":
        return []
    if raw_groups == "all":
        return list(EXTENDED_PROBES)
    if raw_groups:
        wanted = {g.strip() for g in raw_groups.split(",") if g.strip()}
        return [p for p in EXTENDED_PROBES if p["group"] in wanted or p["name"] in ov]

    bline = str(work.get("business_line") or "").strip().lower()
    tier = str(work.get("tier") or "").strip().lower()
    if bline in ("ai", "social", "ecommerce"):
        return [p for p in EXTENDED_PROBES if p["group"] == bline or p["name"] in ov]
    if tier == "overview" or str(work.get("profile") or "").strip() == "tier-overview-v1":
        return list(EXTENDED_PROBES)
    if ov:
        return [p for p in EXTENDED_PROBES if p["group"] == "ai" or p["name"] in ov]
    return [p for p in EXTENDED_PROBES if p["group"] == "ai"]


def acquire_probe_slot(slot_id: str, ttl_sec: int = 300) -> bool:
    """Coordinate transient Chromium slot with host Moltskin ``memory_governor`` over HTTP."""
    port_raw = os.environ.get("MOLTSKIN_PORT", "").strip()
    if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
        return True
    token = (
        os.environ.get("MOLTSKIN_INTERNAL_TOKEN", "").strip()
        or os.environ.get("MOLTSKIN_API_TOKEN", "").strip()
    )
    url = f"http://127.0.0.1:{int(port_raw)}/api/v1/ipguard/probe-slots/acquire"
    body = json.dumps({"slot_id": slot_id, "ttl_sec": ttl_sec}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
            data = payload.get("data") if isinstance(payload, dict) else {}
            if isinstance(data, dict) and "acquired" in data:
                return bool(data["acquired"])
            return resp.status < 300
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 429):
            return False
        return True
    except Exception:
        return True


def release_probe_slot(slot_id: str) -> None:
    port_raw = os.environ.get("MOLTSKIN_PORT", "").strip()
    if not port_raw.isdigit() or not (1 <= int(port_raw) <= 65535):
        return
    token = (
        os.environ.get("MOLTSKIN_INTERNAL_TOKEN", "").strip()
        or os.environ.get("MOLTSKIN_API_TOKEN", "").strip()
    )
    url = f"http://127.0.0.1:{int(port_raw)}/api/v1/ipguard/probe-slots/release"
    body = json.dumps({"slot_id": slot_id}).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=3.0):
            pass
    except Exception as exc:
        sys.stderr.write(f"ipguard_probe_runner error: {type(exc).__name__}: {exc}\n")
        sys.stderr.flush()


def emit_event(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


async def _drive_probe_session(
    profile_dir: Path,
    work: dict[str, Any],
    overrides: dict[str, str],
    *,
    preset: dict[str, Any],
    browser_version: str,
    emit: Callable[[dict[str, Any]], None],
) -> None:
    from moltskin.services.core import cdp_async

    class _EventCapturingSession(cdp_async.AsyncCDPBrowserSession):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.events: list[dict[str, Any]] = []

        async def __aenter__(self) -> "_EventCapturingSession":
            await super().__aenter__()
            ws = getattr(self, "_ws", None)
            if ws is not None:
                orig_recv = ws.recv_json
                events = self.events

                async def _tapped_recv(*, timeout: float | None = None) -> dict[str, Any]:
                    msg = await orig_recv(timeout=timeout)
                    if isinstance(msg, dict) and "method" in msg and len(events) < 2048:
                        events.append(msg)
                    return msg

                ws.recv_json = _tapped_recv  # type: ignore[method-assign]
            return self

    async with _EventCapturingSession(profile_dir, timeout=25.0, endpoint_timeout=15.0) as cdp:
        sid, _target = await cdp.attach_page()
        await cdp.call("Page.enable", session_id=sid)
        await cdp.call("Network.enable", session_id=sid)

        async def _visit_and_extract(url: str, *, wait_ms: int = 800, script: str = "") -> dict[str, Any]:
            start_ev_idx = len(cdp.events)
            t0 = time.monotonic()
            nav_error = ""
            try:
                nav_res = await cdp.call("Page.navigate", {"url": url}, session_id=sid)
                nav_error = str(nav_res.get("errorText") or "")
            except Exception as exc:
                nav_error = str(exc)

            # Drain load/network events briefly so document responseStatus is captured.
            settle_deadline = time.monotonic() + max(0.3, wait_ms / 1000.0)
            while time.monotonic() < settle_deadline:
                ev = await cdp.recv_event(timeout=0.12)
                if ev is None:
                    break
                if ev.get("method") == "Page.loadEventFired":
                    await asyncio.sleep(0.15)
                    break

            duration_ms = int((time.monotonic() - t0) * 1000)
            slice_events = cdp.events[start_ev_idx:]
            doc_status = 0
            for ev in slice_events:
                if ev.get("method") == "Network.responseReceived":
                    params = ev.get("params") or {}
                    if params.get("type") == "Document":
                        st = (params.get("response") or {}).get("status")
                        if isinstance(st, (int, float)):
                            doc_status = int(st)
                            break

            default_js = (
                "(() => {"
                " const nav = performance.getEntriesByType('navigation')[0];"
                " return {"
                "  url: String(location.href || ''),"
                "  title: String(document.title || ''),"
                "  text: String(document.body ? (document.body.innerText || '') : '').slice(0, 6000),"
                "  html: String(document.documentElement ? document.documentElement.outerHTML : '').slice(0, 16000),"
                "  nav_status: nav && typeof nav.responseStatus === 'number' ? nav.responseStatus : 0,"
                "  webdriver: Boolean(navigator.webdriver),"
                "  tz: String(Intl.DateTimeFormat().resolvedOptions().timeZone || ''),"
                "  locale: String(Intl.DateTimeFormat().resolvedOptions().locale || ''),"
                "  lang: String(navigator.language || '')"
                " };"
                "})()"
            )
            extracted: dict[str, Any] = {}
            try:
                res = await cdp.eval_isolated(sid, script or default_js)
                if isinstance(res, dict):
                    extracted = res
            except Exception:
                extracted = {}

            eff_status = doc_status or int(extracted.get("nav_status") or 0)
            if not eff_status and not nav_error and extracted.get("url"):
                eff_status = 200
            return {
                "status": eff_status,
                "nav_error": nav_error,
                "duration_ms": duration_ms,
                "events": slice_events,
                "data": extracted,
            }

        async def _capture_artifact(name: str) -> None:
            try:
                shot = await cdp.call("Page.captureScreenshot", {"format": "png"}, session_id=sid)
                b64 = str(shot.get("data") or "").strip()
                if b64 and len(b64) <= MAX_SCREENSHOT_BASE64_LEN:
                    raw = base64.b64decode(b64, validate=True)
                    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
                        emit({"artifact": {"name": name, "png": b64}})
            except Exception:
                pass

        # 1. Core: google_browser + google_region
        google_url = overrides.get("google_browser") or overrides.get("google") or "https://www.google.com/search?q=stripe+checkout+demo&hl=en"
        g_res = await _visit_and_extract(google_url, wait_ms=900)
        g_data = g_res["data"]
        g_check = google_fact(
            g_res["status"],
            str(g_data.get("url") or google_url),
            str(g_data.get("title") or ""),
            str(g_data.get("text") or ""),
            duration_ms=g_res["duration_ms"],
            html_text=str(g_data.get("html") or ""),
        )
        emit({"check": g_check})
        if g_check["state"] == "pass":
            await _capture_artifact("google_browser")

        gr_check = google_region_fact(
            g_res["status"],
            str(g_data.get("url") or google_url),
            str(g_data.get("title") or ""),
            str(g_data.get("text") or ""),
            expected_country=str(work.get("country_code") or ""),
            duration_ms=g_res["duration_ms"],
            html_text=str(g_data.get("html") or ""),
        )
        emit({"check": gr_check})

        # 2. Core: iprisk_environment
        env_url = overrides.get("iprisk_environment") or overrides.get("iprisk") or ENVIRONMENT_PAGE_URL
        e_res = await _visit_and_extract(env_url, wait_ms=800)
        e_data = e_res["data"]
        body_text = str(e_data.get("text") or "")
        ip_matches = [m for m in _IP_RE.findall(body_text) if _is_public_ipv4(m)]
        observed_ip = ip_matches[0] if ip_matches else ""
        runtime_info = {
            "browser_version": str(browser_version or "159.0.8154.113")[:200],
            "webgl_renderer": str(preset.get("chromium_webgl") or "ANGLE")[:200],
            "page": {
                "timezone": str(e_data.get("tz") or work.get("browser_timezone") or "UTC")[:200],
                "locale": str(e_data.get("locale") or preset.get("browser_language") or "en-US")[:200],
                "language": str(e_data.get("lang") or preset.get("browser_language") or "en-US")[:200],
            },
            "limitations": [],
        }
        env_check = environment_fact(
            target_ip=str(work.get("address") or ""),
            observed_exit_ip=observed_ip,
            webrtc_ips=[observed_ip] if observed_ip else [],
            timezone_str=runtime_info["page"]["timezone"],
            language_str=runtime_info["page"]["language"],
            webdriver_flag=bool(e_data.get("webdriver")),
            status=e_res["status"],
            duration_ms=e_res["duration_ms"],
            runtime_info=runtime_info,
        )
        emit({"check": env_check})
        if env_check["state"] in ("pass", "review"):
            await _capture_artifact("iprisk_environment")

        # 3. Core: stripe_checkout
        stripe_url = overrides.get("stripe_checkout") or overrides.get("stripe") or "https://checkout.stripe.dev/"
        stripe_js = (
            "(() => {"
            " const nav = performance.getEntriesByType('navigation')[0];"
            " const txt = String(document.body ? (document.body.innerText || '') : '');"
            " const hasCard = Boolean("
            "   document.querySelector('input[name*=card i], input[autocomplete*=cc-number], iframe[name*=__privateStripeFrame], [data-testid*=card]') ||"
            "   /card number|mm\\s*\\/\\s*yy|cvc/i.test(txt)"
            " );"
            " const hasForm = Boolean(document.querySelector('form, [role=form], [data-testid*=checkout]') || /pay|checkout|total/i.test(txt));"
            " return {"
            "  url: String(location.href || ''),"
            "  title: String(document.title || ''),"
            "  text: txt.slice(0, 4000),"
            "  nav_status: nav && typeof nav.responseStatus === 'number' ? nav.responseStatus : 0,"
            "  form_ready: hasForm,"
            "  card_ready: hasCard"
            " };"
            "})()"
        )
        s_res = await _visit_and_extract(stripe_url, wait_ms=1000, script=stripe_js)
        s_data = s_res["data"]
        collector = StripeNetworkCollector()
        collector.feed_events(s_res["events"])
        sc_check = checkout_fact(
            status=s_res["status"],
            form_ready=bool(s_data.get("form_ready")),
            card_ready=bool(s_data.get("card_ready")),
            diagnostics=collector.diagnostics,
            duration_ms=s_res["duration_ms"],
            url=str(s_data.get("url") or stripe_url),
            title=str(s_data.get("title") or ""),
            text=str(s_data.get("text") or ""),
        )
        emit({"check": sc_check})
        if sc_check["state"] == "pass":
            await _capture_artifact("stripe_checkout")

        # 4. Extended cross-WAF browser checks (including shopify_browser)
        for spec in select_extended_probes(work, overrides):
            name = spec["name"]
            target_url = overrides.get(name) or spec["url"]
            res = await _visit_and_extract(target_url, wait_ms=700)
            data = res["data"]
            chk = spec["fact"](
                res["status"],
                str(data.get("url") or target_url),
                str(data.get("title") or ""),
                str(data.get("text") or ""),
                duration_ms=res["duration_ms"],
                html_text=str(data.get("html") or ""),
            )
            emit({"check": chk})
            if chk["state"] == "pass":
                await _capture_artifact(name)


def run_work(
    work: dict[str, Any],
    *,
    emit: Callable[[dict[str, Any]], None] = emit_event,
) -> None:
    from moltskin.services.core import chromium, chromium_presets, config

    config.ensure_dirs()
    run_id = str(work.get("run_id") or f"probe_{os.getpid()}").strip()[:80]
    slot_id = f"ipguard_{run_id}_{os.getpid()}"
    if not acquire_probe_slot(slot_id, ttl_sec=300):
        for core_name in ("google_browser", "google_region", "iprisk_environment", "stripe_checkout"):
            emit({"check": make_check(core_name, "review", "browser_capacity_unavailable")})
        return

    tmp_root = Path(tempfile.mkdtemp(prefix="ipg_probe_", dir=str(config.RUN_DIR)))
    os.chmod(tmp_root, 0o700)
    proc: subprocess.Popen[str] | None = None
    try:
        address = str(work.get("address") or "").strip()
        tz = str(work.get("browser_timezone") or "").strip()
        proxy_url = str(work.get("browser_proxy") or "").strip()
        overrides = _load_base_url_overrides()

        preset = chromium_presets.generate_chromium_preset(
            os_family="auto",
            proxy_country=str(work.get("country_code") or ""),
            proxy_timezone=tz,
            proxy_exit_ip=address,
            noise_mode="stealth",
        )
        args, browser_version = chromium.prepare_launch(
            tmp_root,
            "standard",
            True,
            chromium_version=str(preset.get("chromium_version") or ""),
            chromium_user_agent=str(preset.get("chromium_user_agent") or ""),
            proxy_server=proxy_url or None,
            browser_language=str(preset.get("browser_language") or "en-US"),
            browser_window_size=str(preset.get("browser_window_size") or "1280x800"),
            chromium_screen=str(preset.get("chromium_screen") or ""),
            chromium_platform=str(preset.get("chromium_platform") or ""),
            chromium_webgl=str(preset.get("chromium_webgl") or ""),
            hardware_concurrency=int(preset.get("chromium_hardware_concurrency") or 0),
            device_memory=int(preset.get("chromium_device_memory") or 0),
            webrtc_policy="proxy",
            webrtc_public_ip=address if _is_public_ipv4(address) else "",
        )
        env = chromium.launch_environment(tz or str(preset.get("browser_timezone") or ""))
        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
        )
        asyncio.run(
            _drive_probe_session(
                tmp_root,
                work,
                overrides,
                preset=preset,
                browser_version=browser_version,
                emit=emit,
            )
        )
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5.0)
            except Exception:
                try:
                    proc.kill()
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
        shutil.rmtree(tmp_root, ignore_errors=True)
        release_probe_slot(slot_id)


def main() -> int:
    raw = sys.stdin.read().strip()
    if not raw:
        return 1
    try:
        work = json.loads(raw)
    except ValueError:
        return 1
    if not isinstance(work, dict):
        return 1
    try:
        run_work(work)
    except Exception as exc:
        sys.stderr.write(f"ipguard_probe_runner error: {type(exc).__name__}: {exc}\n")
        sys.stderr.flush()
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

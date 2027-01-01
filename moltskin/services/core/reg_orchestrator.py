"""Multi-window registration orchestrator: dual-track SOP + offline DOM Side-Agent + Live View takeover."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from . import (
    cdp,
    chromium_presets,
    config,
    db,
    ipguard_gate,
    launcher,
    profile_defaults,
    proxy_checker,
    reg_attribution,
    reg_resources,
    reg_templates,
    secret_store,
    vault,
)

_log = logging.getLogger(__name__)

MAX_REG_CONCURRENCY = 20
_EXECUTOR = ThreadPoolExecutor(max_workers=MAX_REG_CONCURRENCY, thread_name_prefix="moltskin-reg")

_STATE_LOCK = threading.Lock()
_ACTIVE_TASK_IDS: set[str] = set()
_ACTIVE_ATTEMPT_IDS: set[str] = set()
_TASK_PAUSE_EVENTS: dict[str, threading.Event] = {}
_TASK_CANCEL_EVENTS: dict[str, threading.Event] = {}
_TAKEOVER_WAITERS: dict[str, dict[str, Any]] = {}

_CHALLENGE_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("turnstile", ("cf-turnstile", "challenges.cloudflare.com", "just a moment", "cf-browser-verification")),
    ("arkose", ("arkoselabs", "funcaptcha", "arkose")),
    ("datadome", ("datadome", "captcha-delivery", "window.dd")),
    ("perimeterx", ("px-captcha", "perimeterx", "px-cdn.net")),
    ("hcaptcha", ("hcaptcha.com", "h-captcha", "hcaptcha")),
    ("recaptcha", ("g-recaptcha", "recaptcha/api", "recaptcha")),
    ("phone_verify", ("verify your phone", "phone verification", "enter phone number to verify")),
    ("risk_gate", ("unusual traffic", "verify you are human", "account suspended", "access denied", "security check")),
)

_BUILTIN_TEMPLATES: dict[str, dict[str, Any]] = {
    "generic_custom": {
        "key": "generic_custom",
        "platform": "custom",
        "vertical": "custom",
        "label": "Generic Web Registration SOP",
        "start_url": "about:blank",
        "steps": [
            {"action": "navigate", "url": "{start_url}"},
            {"action": "check_challenge"},
            {"action": "type_human", "selector": "input[type='email'], input[name*='email' i]", "value": "{email}", "intent": "email"},
            {"action": "type_human", "selector": "input[type='password'], input[name*='pass' i]", "value": "{password}", "intent": "password"},
            {"action": "click_human", "selector": "button[type='submit'], input[type='submit']", "intent": "submit continue create"},
            {"action": "check_challenge"},
            {"action": "assert_success", "url_contains": "success", "text_contains": "welcome"},
        ],
        "challenge_hints": ["captcha", "turnstile", "verify you are human"],
        "success_hints": ["welcome", "dashboard", "account created", "success"],
        "distilled": 0,
    },
    "shopify_signup": {
        "key": "shopify_signup",
        "platform": "shopify",
        "vertical": "ecommerce",
        "label": "Shopify Account Registration SOP",
        "start_url": "https://accounts.shopify.com/signup",
        "steps": [
            {"action": "navigate", "url": "{start_url}"},
            {"action": "check_challenge"},
            {"action": "type_human", "selector": "input[type='email'], input[name='account[email]']", "value": "{email}", "intent": "email"},
            {"action": "type_human", "selector": "input[type='password'], input[name='account[password]']", "value": "{password}", "intent": "password"},
            {"action": "click_human", "selector": "button[type='submit']", "intent": "create shopify account submit"},
            {"action": "check_challenge"},
            {"action": "assert_success", "text_contains": "shopify"},
        ],
        "challenge_hints": ["hcaptcha", "challenges.cloudflare.com", "verify"],
        "success_hints": ["admin.shopify.com", "dashboard", "welcome"],
        "distilled": 0,
    },
}


def active_task_ids() -> set[str]:
    with _STATE_LOCK:
        return set(_ACTIVE_TASK_IDS)


def active_attempt_ids() -> set[str]:
    with _STATE_LOCK:
        return set(_ACTIVE_ATTEMPT_IDS)


def is_attempt_active(attempt_id: str) -> bool:
    with _STATE_LOCK:
        return attempt_id in _ACTIVE_ATTEMPT_IDS


def _evidence_dir() -> Path:
    d = config.DATA_DIR / "reg-evidence"
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    return d


def _normalize_template(row: dict[str, Any]) -> dict[str, Any]:
    def _json_list(val: Any) -> list[Any]:
        if isinstance(val, list):
            return val
        try:
            parsed = json.loads(val or "[]")
            return parsed if isinstance(parsed, list) else []
        except (TypeError, ValueError):
            return []

    return {
        "key": str(row.get("key") or ""),
        "platform": str(row.get("platform") or "custom"),
        "vertical": str(row.get("vertical") or "custom"),
        "label": str(row.get("label") or row.get("key") or ""),
        "start_url": str(row.get("start_url") or "about:blank"),
        "steps": _json_list(row.get("steps") if "steps" in row else row.get("steps_json")),
        "challenge_hints": _json_list(row.get("challenge_hints")),
        "success_hints": _json_list(row.get("success_hints")),
        "distilled": bool(int(row.get("distilled") or 0)),
        "updated_at": str(row.get("updated_at") or ""),
    }


def list_templates() -> list[dict[str, Any]]:
    return reg_templates.list_templates()


def get_template(template_key: str) -> dict[str, Any] | None:
    return reg_templates.get_template(template_key)


def upsert_template(payload: dict[str, Any]) -> dict[str, Any]:
    key = re.sub(r"[^a-zA-Z0-9_.-]+", "_", str(payload.get("key") or "").strip())[:80]
    if not key:
        raise ValueError("模板 key 不能为空")
    platform = str(payload.get("platform") or "custom").strip().lower()[:64] or "custom"
    vertical = str(payload.get("vertical") or "custom").strip().lower()
    if vertical not in ("ai", "social", "ecommerce", "custom"):
        vertical = "custom"
    label = str(payload.get("label") or key).strip()[:160]
    start_url = str(payload.get("start_url") or "about:blank").strip()[:1024]
    steps = payload.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("模板 steps 必须为非空步骤数组")
    ch_hints = payload.get("challenge_hints") if isinstance(payload.get("challenge_hints"), list) else []
    ok_hints = payload.get("success_hints") if isinstance(payload.get("success_hints"), list) else []
    distilled = 1 if payload.get("distilled") else 0
    now = db.now()

    with db.session() as conn:
        conn.execute(
            """
            INSERT INTO reg_templates(
              key, platform, vertical, label, start_url, steps_json, challenge_hints, success_hints, distilled, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET
              platform = excluded.platform,
              vertical = excluded.vertical,
              label = excluded.label,
              start_url = excluded.start_url,
              steps_json = excluded.steps_json,
              challenge_hints = excluded.challenge_hints,
              success_hints = excluded.success_hints,
              distilled = excluded.distilled,
              updated_at = excluded.updated_at
            """,
            (
                key,
                platform,
                vertical,
                label,
                start_url,
                json.dumps(steps, ensure_ascii=False),
                json.dumps(ch_hints, ensure_ascii=False),
                json.dumps(ok_hints, ensure_ascii=False),
                distilled,
                now,
            ),
        )
        row = conn.execute("SELECT * FROM reg_templates WHERE key=?", (key,)).fetchone()
    return _normalize_template(dict(row)) if row else {}


def _serialize_task(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    try:
        opts = json.loads(row["options_json"] or "{}")
    except (TypeError, ValueError):
        opts = {}
    return {
        "id": str(row["id"]),
        "name": str(row["name"]),
        "platform": str(row["platform"]),
        "template_key": str(row["template_key"]),
        "target_count": int(row["target_count"] or 1),
        "max_concurrency": int(row["max_concurrency"] or 2),
        "auto_retry_clean_ip": bool(int(row["auto_retry_clean_ip"] if row["auto_retry_clean_ip"] is not None else 1)),
        "takeover_timeout_sec": int(row["takeover_timeout_sec"] or 300),
        "options": opts if isinstance(opts, dict) else {},
        "status": str(row["status"] or "queued"),
        "succeeded_count": int(row["succeeded_count"] or 0),
        "failed_count": int(row["failed_count"] or 0),
        "created_at": str(row["created_at"] or ""),
        "updated_at": str(row["updated_at"] or ""),
    }


def _serialize_attempt(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    try:
        trace = json.loads(row["trace_json"] or "[]")
    except (TypeError, ValueError):
        trace = []
    return {
        "id": str(row["id"]),
        "task_id": str(row["task_id"]),
        "attempt_index": int(row["attempt_index"] or 1),
        "profile_id": row["profile_id"] or "",
        "proxy_id": row["proxy_id"] or "",
        "exit_ip": str(row["exit_ip"] or ""),
        "subnet24": str(row["subnet24"] or ""),
        "email_id": row["email_id"] or "",
        "phone_id": row["phone_id"] or "",
        "persona_id": row["persona_id"] or "",
        "track_used": str(row["track_used"] or "primary_sop"),
        "current_step": str(row["current_step"] or ""),
        "target_reached": bool(int(row["target_reached"] or 0)),
        "status": str(row["status"] or "queued"),
        "attribution_code": str(row["attribution_code"] or ""),
        "error_message": str(row["error_message"] or ""),
        "evidence_path": str(row["evidence_path"] or ""),
        "trace": trace if isinstance(trace, list) else [],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "created_at": str(row["created_at"] or ""),
        "updated_at": str(row["updated_at"] or ""),
    }


def _serialize_takeover(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "attempt_id": str(row["attempt_id"]),
        "task_id": str(row["task_id"]),
        "profile_id": str(row["profile_id"]),
        "platform": str(row["platform"]),
        "exit_ip": str(row["exit_ip"] or ""),
        "challenge_kind": str(row["challenge_kind"] or "captcha"),
        "reason": str(row["reason"] or ""),
        "screenshot_path": str(row["screenshot_path"] or ""),
        "status": str(row["status"] or "pending"),
        "expires_at": str(row["expires_at"] or ""),
        "resolved_at": row["resolved_at"],
        "created_at": str(row["created_at"] or ""),
    }


def list_tasks(*, status: str = "", limit: int = 100) -> list[dict[str, Any]]:
    eff_limit = max(1, min(int(limit or 100), 500))
    clauses = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status.strip().lower())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.session() as conn:
        rows = conn.execute(
            f"SELECT * FROM reg_tasks {where_sql} ORDER BY created_at DESC LIMIT ?",
            (*params, eff_limit),
        ).fetchall()
    return [_serialize_task(r) for r in rows]


def get_task(task_id: str, *, allowed_profile_ids: frozenset[str] | None = None) -> dict[str, Any] | None:
    with db.session() as conn:
        row = conn.execute("SELECT * FROM reg_tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            return None
        att_rows = conn.execute(
            "SELECT * FROM reg_attempts WHERE task_id=? ORDER BY attempt_index ASC, created_at ASC",
            (task_id,),
        ).fetchall()
        tk_rows = conn.execute(
            "SELECT * FROM reg_takeovers WHERE task_id=? ORDER BY created_at DESC",
            (task_id,),
        ).fetchall()
    task_dict = _serialize_task(row)
    attempts = [_serialize_attempt(r) for r in att_rows]
    takeovers = [_serialize_takeover(r) for r in tk_rows]
    if allowed_profile_ids is not None:
        attempts = [a for a in attempts if a.get("profile_id") in allowed_profile_ids]
        takeovers = [t for t in takeovers if t.get("profile_id") in allowed_profile_ids]
    task_dict["attempts"] = attempts
    task_dict["takeovers"] = takeovers
    return task_dict


def list_attempts(
    *,
    task_id: str = "",
    status: str = "",
    limit: int = 200,
    allowed_profile_ids: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    eff_limit = max(1, min(int(limit or 200), 1000))
    clauses = []
    params: list[Any] = []
    if task_id:
        clauses.append("task_id = ?")
        params.append(task_id.strip())
    if status:
        clauses.append("status = ?")
        params.append(status.strip().lower())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.session() as conn:
        rows = conn.execute(
            f"SELECT * FROM reg_attempts {where_sql} ORDER BY created_at DESC LIMIT ?",
            (*params, eff_limit),
        ).fetchall()
    items = [_serialize_attempt(r) for r in rows]
    if allowed_profile_ids is not None:
        items = [it for it in items if it.get("profile_id") in allowed_profile_ids]
    return items


def list_takeovers(
    *,
    status: str = "",
    limit: int = 100,
    allowed_profile_ids: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    eff_limit = max(1, min(int(limit or 100), 500))
    clauses = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status.strip().lower())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.session() as conn:
        rows = conn.execute(
            f"SELECT * FROM reg_takeovers {where_sql} ORDER BY created_at DESC LIMIT ?",
            (*params, eff_limit),
        ).fetchall()
    items = [_serialize_takeover(r) for r in rows]
    if allowed_profile_ids is not None:
        items = [it for it in items if it.get("profile_id") in allowed_profile_ids]
    return items


def resolve_takeover(takeover_id: str, action: str, *, note: str = "") -> dict[str, Any]:
    clean_action = str(action or "").strip().lower()
    if clean_action not in ("resume", "abandon"):
        raise ValueError("takeover action 仅支持 resume 或 abandon")
    new_status = "resumed" if clean_action == "resume" else "abandoned"
    now = db.now()

    with db.session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM reg_takeovers WHERE id=?", (takeover_id,)).fetchone()
        if row is None:
            raise KeyError("接管工单不存在")
        if row["status"] != "pending":
            raise ValueError(f"接管工单状态为 {row['status']}，不可重复操作")
        conn.execute(
            "UPDATE reg_takeovers SET status=?, resolved_at=? WHERE id=? AND status='pending'",
            (new_status, now, takeover_id),
        )
        updated = conn.execute("SELECT * FROM reg_takeovers WHERE id=?", (takeover_id,)).fetchone()

    with _STATE_LOCK:
        waiter = _TAKEOVER_WAITERS.get(takeover_id)
        if waiter is not None:
            waiter["action"] = clean_action
            waiter["note"] = note
            waiter["event"].set()

    db.log("reg.takeover_resolve", takeover_id, {"action": clean_action, "note": note[:200]})
    return _serialize_takeover(updated) if updated else {}


def _set_task_control(task_id: str, action: str) -> dict[str, Any]:
    clean = str(action or "").strip().lower()
    if clean not in ("pause", "cancel", "resume"):
        raise ValueError("仅支持 pause / cancel / resume")
    with db.session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM reg_tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            raise KeyError("注册任务不存在")
        cur_st = row["status"]
        if clean == "pause":
            if cur_st in ("completed", "cancelled", "failed"):
                raise ValueError(f"任务状态为 {cur_st}，不可暂停")
            new_st = "paused"
            with _STATE_LOCK:
                ev = _TASK_PAUSE_EVENTS.get(task_id)
                if ev is not None:
                    ev.clear()
        elif clean == "resume":
            if cur_st in ("completed", "cancelled", "failed"):
                raise ValueError(f"任务状态为 {cur_st}，不可恢复")
            new_st = "running"
            with _STATE_LOCK:
                ev = _TASK_PAUSE_EVENTS.get(task_id)
                if ev is not None:
                    ev.set()
        else:  # cancel
            new_st = "cancelled"
            with _STATE_LOCK:
                cev = _TASK_CANCEL_EVENTS.get(task_id)
                if cev is not None:
                    cev.set()
                pev = _TASK_PAUSE_EVENTS.get(task_id)
                if pev is not None:
                    pev.set()
                # Wake any pending takeovers for this task so worker exits immediately.
                for waiter in list(_TAKEOVER_WAITERS.values()):
                    if waiter.get("task_id") == task_id:
                        waiter["action"] = "abandon"
                        waiter["event"].set()
        conn.execute(
            "UPDATE reg_tasks SET status=?, updated_at=? WHERE id=?",
            (new_st, db.now(), task_id),
        )
        updated = conn.execute("SELECT * FROM reg_tasks WHERE id=?", (task_id,)).fetchone()
    db.log("reg.task_control", task_id, {"action": clean})
    return _serialize_task(updated) if updated else {}


def pause_task(task_id: str) -> dict[str, Any]:
    return _set_task_control(task_id, "pause")


def resume_task(task_id: str) -> dict[str, Any]:
    return _set_task_control(task_id, "resume")


def cancel_task(task_id: str) -> dict[str, Any]:
    return _set_task_control(task_id, "cancel")


def _record_attribution_best_effort(
    *,
    attempt_id: str,
    platform: str,
    template_key: str,
    exit_ip: str,
    subnet24: str,
    asn: int,
    supplier: str,
    outcome: str,
    attribution_code: str,
    captcha_triggered: bool,
    track_used: str,
    duration_ms: int,
) -> None:
    try:
        reg_attribution.record_attempt_attribution(
            attempt_id=attempt_id,
            platform=platform,
            template_key=template_key,
            exit_ip=exit_ip,
            subnet24=subnet24,
            asn=asn,
            supplier=supplier,
            outcome=outcome,
            attribution_code=attribution_code,
            captcha_triggered=captcha_triggered,
            track_used=track_used,
            duration_ms=duration_ms,
        )
    except Exception:  # noqa: BLE001
        pass


def _capture_evidence_png(profile_dir: Path, attempt_id: str, tag: str) -> str:
    try:
        shot = cdp.screenshot(profile_dir)
        b64 = str((shot or {}).get("data_base64") or (shot or {}).get("data") or "").strip()
        if not b64:
            return ""
        import base64
        raw = base64.b64decode(b64)
        out_path = _evidence_dir() / f"{attempt_id}_{re.sub(r'[^a-zA-Z0-9_-]+', '_', tag)}.png"
        out_path.write_bytes(raw)
        return str(out_path)
    except Exception:  # noqa: BLE001
        return ""


_CHALLENGE_DOM_PROBE_JS = r"""(() => {
  try {
    const hits = [];
    const sels = [
      '.cf-turnstile',
      '[data-sitekey]',
      "iframe[src*='challenges.cloudflare.com']",
      "script[src*='challenges.cloudflare.com']",
      "iframe[src*='hcaptcha.com']",
      "iframe[src*='arkoselabs.com']",
      "iframe[src*='funcaptcha.com']",
      '.g-recaptcha',
      "iframe[src*='recaptcha']",
      '#px-captcha',
      '.h-captcha',
    ];
    for (const s of sels) {
      if (document.querySelector(s)) hits.push(s);
    }
    if (window.dd) hits.push('window.dd');
    if (window._cf_chl_opt) hits.push('window._cf_chl_opt');
    if (window.turnstile) hits.push('window.turnstile');
    const html = (document.documentElement && document.documentElement.outerHTML || '').slice(0, 16000);
    return { hits, html };
  } catch (e) {
    return { hits: [], html: '' };
  }
})()"""


def _detect_challenge(profile_dir: Path, custom_hints: list[str] | None = None) -> tuple[str, str] | None:
    try:
        snap = cdp.snapshot(profile_dir, max_elements=80, include_text=True)
    except Exception:  # noqa: BLE001
        return None
    url = str(snap.get("url") or "")
    title = str(snap.get("title") or "")
    text = str(snap.get("text") or "")[:4000]
    elems = snap.get("elements") or []
    elem_blob = " ".join(
        f"{e.get('tag', '')} {e.get('id', '')} {e.get('name', '')} {e.get('text', '')} {e.get('aria_label', '')}"
        for e in elems
        if isinstance(e, dict)
    )
    dom_blob = ""
    has_devtools = (Path(profile_dir) / "DevToolsActivePort").is_file()
    eval_patched = getattr(cdp.evaluate, "__module__", "") != "moltskin.services.core.cdp"
    if has_devtools or eval_patched:
        try:
            dom_res = cdp.evaluate(profile_dir, _CHALLENGE_DOM_PROBE_JS)
            if isinstance(dom_res, dict) and "result" in dom_res and "hits" not in dom_res and "html" not in dom_res:
                dom_res = dom_res.get("result")
            if isinstance(dom_res, str):
                dom_blob = dom_res[:16000]
            elif isinstance(dom_res, dict):
                hits = " ".join(str(h) for h in (dom_res.get("hits") or []))
                html = str(dom_res.get("html") or "")[:16000]
                dom_blob = f"{hits}\n{html}"
        except Exception:  # noqa: BLE001
            dom_blob = ""

    haystack = f"{url}\n{title}\n{text}\n{elem_blob}\n{dom_blob}".lower()

    for kind, markers in _CHALLENGE_PATTERNS:
        for m in markers:
            if m in haystack:
                return kind, f"检测到验证/风控拦截标记 ({m})"
    for hint in (custom_hints or ()):
        h = str(hint or "").strip().lower()
        if h and h in haystack:
            return "captcha", f"检测到风控关键词 ({h})"
    return None


def _track2_score_element(elem: dict[str, Any], intent: str, action: str) -> float:
    tokens = [t for t in re.split(r"[^a-z0-9\u4e00-\u9fff]+", intent.lower()) if t]
    if not tokens:
        return 0.0
    tag = str(elem.get("tag") or "").lower()
    etype = str(elem.get("type") or "").lower()
    role = str(elem.get("role") or "").lower()
    blob = " ".join(
        str(elem.get(k) or "").lower()
        for k in ("id", "name", "placeholder", "aria_label", "text", "label")
    )
    score = 0.0
    if action == "type_human" and tag not in ("input", "textarea"):
        return -5.0
    if action == "click_human" and tag not in ("button", "a", "input") and role not in ("button", "link", "menuitem"):
        score -= 1.0
    for tok in tokens:
        if tok in blob:
            score += 3.0
        if tok == etype:
            score += 4.0
        if tok in ("submit", "continue", "create", "next", "register", "signup") and etype == "submit":
            score += 2.5
    return score


def _is_ephemeral_selector(sel: str) -> bool:
    s = str(sel or "").strip()
    if not s:
        return False
    low = s.lower()
    if low.startswith(("snap-ref:", "frame-ref:")):
        return True
    if re.fullmatch(r"@e?\d+", s):
        return True
    return False


def _css_attr_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _build_durable_selector(elem: dict[str, Any]) -> str:
    """Construct a durable CSS selector from snapshot element metadata (never ephemeral refs)."""
    explicit = str(elem.get("selector") or "").strip()
    if explicit and not _is_ephemeral_selector(explicit):
        return explicit
    eid = str(elem.get("id") or "").strip()
    if eid and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", eid):
        return f"#{eid}"
    tag = str(elem.get("tag") or "").strip().lower()
    if tag and not re.fullmatch(r"[a-z][a-z0-9-]*", tag):
        tag = ""
    ename = str(elem.get("name") or "").strip()
    if ename:
        esc = _css_attr_escape(ename)
        return f'{tag}[name="{esc}"]' if tag else f'[name="{esc}"]'
    testid = str(elem.get("data_testid") or elem.get("testid") or "").strip()
    if testid:
        return f'[data-testid="{_css_attr_escape(testid)}"]'
    aria = str(elem.get("aria_label") or "").strip()
    if aria and len(aria) <= 64:
        esc = _css_attr_escape(aria)
        return f'{tag}[aria-label="{esc}"]' if tag else f'[aria-label="{esc}"]'
    etype = str(elem.get("type") or "").strip().lower()
    if tag == "input" and etype:
        return f'input[type="{_css_attr_escape(etype)}"]'
    if tag == "button" and etype == "submit":
        return 'button[type="submit"]'
    return ""


def _track2_llm_find_selector(
    snap: dict[str, Any],
    intent: str,
    action: str,
) -> tuple[str | None, str]:
    """Optional LLM selector recovery via configured ``agent_providers`` (never required)."""
    try:
        from . import agent_providers
        target = agent_providers.resolve_model_target()
    except Exception:  # noqa: BLE001
        return None, ""
    api_key = str(target.get("api_key") or "").strip()
    base_url = str(target.get("base_url") or "").strip()
    model = str(target.get("model") or "").strip()
    proto = str(target.get("protocol") or "openai_chat").strip().lower()
    if not api_key or not base_url or not model or "openai" not in proto:
        return None, ""

    elems = [e for e in (snap.get("elements") or []) if isinstance(e, dict)][:40]
    if not elems:
        return None, ""
    compact = [
        {
            k: e.get(k)
            for k in ("ref", "tag", "type", "role", "id", "name", "placeholder", "aria_label", "text")
            if e.get(k)
        }
        for e in elems
    ]
    prompt = (
        f"Pick one CSS selector or ref from the list below for action={action!r} intent={intent!r}. "
        "Reply ONLY with the exact selector/ref string (or NONE).\n"
        + json.dumps(compact, ensure_ascii=False)[:3500]
    )
    try:
        import httpx
        url = agent_providers._openai_chat_url(base_url)
        with httpx.Client(timeout=8.0, trust_env=False) as client:
            resp = agent_providers._post_limited_openai_chat(
                client,
                url,
                headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                payload={
                    "model": model,
                    "temperature": 0,
                    "messages": [{"role": "user", "content": prompt}],
                },
                token_limit=64,
            )
        if resp.status_code != 200:
            return None, ""
        body = resp.json()
        choices = body.get("choices") or []
        content = str((((choices[0] if choices else {}) or {}).get("message") or {}).get("content") or "").strip()
        cand = content.splitlines()[0].strip().strip("`\"'")
        if not cand or cand.upper() == "NONE" or len(cand) > 120:
            return None, ""
        durable = "" if _is_ephemeral_selector(cand) else cand
        for e in elems:
            if str(e.get("ref") or "").strip() == cand:
                durable = _build_durable_selector(e) or durable
                break
        return cand, durable
    except Exception:  # noqa: BLE001
        return None, ""


def _track2_side_agent_find_selector(
    profile_dir: Path,
    step: dict[str, Any],
) -> tuple[str | None, str, str]:
    """Free offline semantic DOM/accessibility scoring via ``cdp.snapshot()`` (Track 2),
    with optional ``agent_providers`` LLM fallback when an API key is configured.

    Returns ``(live_selector, durable_selector, track_name)`` where ``durable_selector``
    never contains ephemeral per-session ``snap-ref:`` / ``frame-ref:`` tokens.
    """
    intent = str(step.get("intent") or step.get("label") or step.get("value") or "").strip()
    action = str(step.get("action") or "").strip()
    try:
        snap = cdp.snapshot(profile_dir, max_elements=120, include_text=False)
    except Exception:  # noqa: BLE001
        return None, "", "side_agent_dom"
    best_score = 0.0
    best_elem: dict[str, Any] | None = None
    best_idx = -1
    for idx, elem in enumerate(snap.get("elements") or []):
        if not isinstance(elem, dict):
            continue
        sc = _track2_score_element(elem, intent, action)
        if sc > best_score:
            best_score = sc
            best_elem = elem
            best_idx = idx
    if best_score >= 2.0 and best_elem is not None:
        durable = _build_durable_selector(best_elem)
        ref = str(best_elem.get("ref") or "").strip()
        live_sel = ref or durable or f"@{best_idx}"
        return live_sel, durable, "side_agent_dom"
    llm_sel, llm_durable = _track2_llm_find_selector(snap, intent, action)
    if llm_sel:
        return llm_sel, llm_durable, "side_agent_llm"
    return None, "", "side_agent_dom"


def _render_value(raw: Any, ctx: dict[str, str]) -> str:
    text = str(raw or "")
    for k, v in ctx.items():
        text = text.replace("{" + k + "}", str(v or ""))
    return text


def _select_clean_proxy(
    platform: str,
    *,
    preferred_proxy_ids: list[str] | None = None,
    excluded_ips: set[str] | None = None,
) -> dict[str, Any] | None:
    excl = excluded_ips or set()
    with db.session() as conn:
        if preferred_proxy_ids:
            placeholders = ",".join("?" for _ in preferred_proxy_ids)
            rows = conn.execute(
                f"SELECT * FROM proxies WHERE id IN ({placeholders}) AND status NOT IN ('failed','mismatch')",
                list(preferred_proxy_ids),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM proxies WHERE status NOT IN ('failed','mismatch') ORDER BY COALESCE(ipguard_score, purity_score, 50) DESC, created_at ASC"
            ).fetchall()
        ledger_rows = conn.execute("SELECT exit_ip, status FROM ip_registry_ledger").fetchall()
    blocked_ips = {
        str(r["exit_ip"])
        for r in ledger_rows
        if r["status"] in ("locked_permanent", "quarantined", "leased")
    } | excl

    client = None
    sidecar_runs: list[dict[str, Any]] | None = None
    try:
        from . import ipguard_sidecar
        if ipguard_sidecar.sidecar_manager.status().get("running"):
            client = ipguard_sidecar.get_client()
    except Exception:  # noqa: BLE001
        client = None

    for row in rows:
        px = dict(row)
        px_id = str(px.get("id") or "").strip()
        exit_ip = str(px.get("exit_ip") or "").strip()
        if exit_ip and exit_ip in blocked_ips:
            continue
        pchecks_raw = px.get("ipguard_platform_checks_json") or "{}"
        try:
            pchecks = json.loads(pchecks_raw) if isinstance(pchecks_raw, str) else pchecks_raw
        except ValueError:
            pchecks = {}
        if (not isinstance(pchecks, dict) or not pchecks) and client is not None and (exit_ip or px_id):
            try:
                from . import ipguard_sidecar
                if sidecar_runs is None:
                    runs_page = client.list_runs(limit=50)
                    raw_runs = runs_page.get("runs") if isinstance(runs_page, dict) else []
                    sidecar_runs = [r for r in (raw_runs or []) if isinstance(r, dict)]
                for r in sidecar_runs:
                    if str(r.get("status") or "").lower() != "completed":
                        continue
                    r_addr = str(r.get("address") or "").strip()
                    cand = r.get("candidate") if isinstance(r.get("candidate"), dict) else {}
                    r_ext = str(cand.get("external_id") or r.get("external_id") or "").strip()
                    if (exit_ip and r_addr == exit_ip) or (px_id and r_ext == px_id):
                        ipguard_sidecar.project_run_to_proxies(r)
                        pchecks = ipguard_sidecar._extract_platform_checks(r)
                        break
            except Exception:  # noqa: BLE001
                pass
        if isinstance(pchecks, dict) and platform in pchecks:
            pval = pchecks[platform]
            state = (pval.get("state") if isinstance(pval, dict) else pval)
            if str(state or "").strip().lower() in ("fail", "challenge", "blocked"):
                continue
        return px
    return None


def _resolve_proxy_exit_ip_for_preflight(px: dict[str, Any], profile_id: str) -> dict[str, Any]:
    updated = dict(px)
    if bool(updated.get("auto_refresh")) and str(updated.get("refresh_url") or "").strip():
        proxy_checker.trigger_proxy_refresh(str(updated["refresh_url"]), timeout=6.0)
        checked = proxy_checker.check_and_save(dict(updated), exclude_profile_id=profile_id, save_on_failure=False)
        if checked.get("status") not in ("ok", "slow") or not str(checked.get("exit_ip") or "").strip():
            raise ValueError("代理旋转后出口 IP 探测失败")
        updated.update(checked)
    elif not str(updated.get("exit_ip") or "").strip():
        checked = proxy_checker.check_and_save(dict(updated), exclude_profile_id=profile_id, save_on_failure=False)
        if checked.get("status") not in ("ok", "slow") or not str(checked.get("exit_ip") or "").strip():
            raise ValueError("代理尚未解析出有效出口 IP")
        updated.update(checked)
    return updated


def _create_draft_profile(
    conn,
    *,
    task: dict[str, Any],
    proxy: dict[str, Any] | None,
    persona: dict[str, Any],
    email_row: dict[str, Any] | None,
    phone_row: dict[str, Any] | None,
    defaults: dict[str, Any] | None = None,
) -> str:
    pid = f"pf_{secrets.token_hex(6)}"
    now = db.now()
    exit_ip = str((proxy or {}).get("exit_ip") or "").strip()
    country = str((proxy or {}).get("country") or persona.get("country_code") or "US").upper()
    tz = str((proxy or {}).get("timezone") or persona.get("timezone") or "America/New_York")
    preset = chromium_presets.generate_chromium_preset(
        os_family="auto",
        proxy_country=country,
        proxy_timezone=tz,
        proxy_exit_ip=exit_ip,
        noise_mode="stealth",
    )
    defs = defaults if defaults is not None else profile_defaults.get_profile_defaults()
    policies = profile_defaults.normalize_new_profile_policies(
        has_proxy=bool(proxy),
        defaults=defs,
        chromium_user_agent=str(preset.get("chromium_user_agent") or ""),
        cross_os_simulated=False,
    )
    profile_dir = str((config.PROFILES_DIR / pid).resolve())
    plat = str(task.get("platform") or "custom")
    email_addr = str((email_row or {}).get("email") or "")
    phone_num = str((phone_row or {}).get("phone") or "")
    ep_id = str((email_row or {}).get("email_profile_id") or "").strip() or None
    if ep_id is not None:
        if conn.execute("SELECT 1 FROM profiles WHERE id=?", (ep_id,)).fetchone() is None:
            ep_id = None

    conn.execute(
        """
        INSERT INTO profiles(
          id, name, os, engine, proxy_id, headless, local_fonts, media_capture,
          geolocation, webrtc_policy, hardware_reporting, canvas_readback, webgl_debug_info,
          browser_language, browser_timezone, locale_auto, browser_window_size,
          chromium_version, chromium_user_agent, chromium_screen, chromium_platform,
          chromium_webgl, chromium_hardware_concurrency, chromium_device_memory,
          chromium_canvas_noise, chromium_audio_noise, chromium_speech_factory_only,
          social_platform, email_otp_address, email_profile_id, sms_phone, bound_exit_ip,
          user_data_dir, status, created_at, updated_at
        ) VALUES (
          ?, ?, 'native', 'chromium', ?, ?, ?, ?,
          'auto', ?, ?, ?, ?,
          ?, ?, 1, ?,
          ?, ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, 'draft', ?, ?
        )
        """,
        (
            pid,
            f"Reg-{plat}-{pid[-4:]}",
            proxy["id"] if proxy else None,
            1 if task.get("options", {}).get("headless") else 0,
            policies["local_fonts"],
            str(defs.get("media_capture") or "standard"),
            policies["webrtc_policy"],
            str(defs.get("hardware_reporting") or "standard"),
            str(defs.get("canvas_readback") or "standard"),
            str(defs.get("webgl_debug_info") or "standard"),
            str(preset.get("browser_language") or persona.get("locale") or "en-US"),
            tz,
            str(preset.get("browser_window_size") or "1280x800"),
            str(preset.get("chromium_version") or ""),
            policies["chromium_user_agent"],
            str(preset.get("chromium_screen") or ""),
            str(preset.get("chromium_platform") or ""),
            str(preset.get("chromium_webgl") or ""),
            int(preset.get("chromium_hardware_concurrency") or 0),
            int(preset.get("chromium_device_memory") or 0),
            1 if preset.get("chromium_canvas_noise") else 0,
            1 if preset.get("chromium_audio_noise") else 0,
            1 if preset.get("chromium_speech_factory_only") else 0,
            plat,
            email_addr,
            ep_id,
            phone_num,
            exit_ip,
            profile_dir,
            now,
            now,
        ),
    )
    return pid


def _append_trace(
    attempt_id: str,
    step_name: str,
    status: str,
    detail: str = "",
    *,
    action: str = "",
    selector: str = "",
    intent: str = "",
    value: str = "",
    url: str = "",
    expected_len: int | None = None,
    url_contains: str = "",
    text_contains: str = "",
) -> None:
    with db.session() as conn:
        row = conn.execute("SELECT trace_json FROM reg_attempts WHERE id=?", (attempt_id,)).fetchone()
        if row is None:
            return
        try:
            trace = json.loads(row["trace_json"] or "[]")
            if not isinstance(trace, list):
                trace = []
        except ValueError:
            trace = []
        entry: dict[str, Any] = {"step": step_name, "status": status, "detail": detail[:240], "ts": db.now()}
        if action:
            entry["action"] = action
        if selector and not _is_ephemeral_selector(selector):
            entry["selector"] = selector[:200]
        if intent:
            entry["intent"] = intent[:120]
        if value:
            # Store only template placeholder / masked expression, never plaintext rendered secrets.
            entry["value"] = value[:120]
        if url:
            entry["url"] = url[:500]
        if expected_len is not None:
            entry["expected_len"] = int(expected_len)
        if url_contains:
            entry["url_contains"] = url_contains[:200]
        if text_contains:
            entry["text_contains"] = text_contains[:200]
        trace.append(entry)
        conn.execute(
            "UPDATE reg_attempts SET current_step=?, trace_json=?, updated_at=? WHERE id=?",
            (step_name[:120], json.dumps(trace[-80:], ensure_ascii=False), db.now(), attempt_id),
        )


def _run_single_attempt(
    task: dict[str, Any],
    template: dict[str, Any],
    attempt_index: int,
    excluded_ips: set[str],
    *,
    pause_ev: threading.Event,
    cancel_ev: threading.Event,
) -> tuple[bool, str, bool]:
    """Execute one end-to-end registration attempt. Returns (succeeded, exit_ip, retryable)."""
    attempt_id = f"ratt_{secrets.token_hex(6)}"
    task_id = task["id"]
    platform = task["platform"]
    opts = task.get("options") or {}
    t_start = time.monotonic()

    with _STATE_LOCK:
        _ACTIVE_ATTEMPT_IDS.add(attempt_id)

    now = db.now()
    with db.session() as conn:
        conn.execute(
            """
            INSERT INTO reg_attempts(
              id, task_id, attempt_index, track_used, status, started_at, created_at, updated_at
            ) VALUES (?, ?, ?, 'primary_sop', 'preflight', ?, ?, ?)
            """,
            (attempt_id, task_id, attempt_index, now, now, now),
        )

    profile_id = ""
    proxy: dict[str, Any] | None = None
    exit_ip = ""
    subnet24 = ""
    asn = 0
    supplier = ""
    lease_token = ""
    email_row: dict[str, Any] | None = None
    phone_row: dict[str, Any] | None = None
    persona: dict[str, Any] | None = None
    target_reached = False
    captcha_triggered = False
    track_used = "primary_sop"
    browser_started = False
    profile_dir: Path | None = None

    try:
        pause_ev.wait()
        if cancel_ev.is_set():
            raise InterruptedError("任务已取消")

        pref_proxies = opts.get("proxy_ids") if isinstance(opts.get("proxy_ids"), list) else None
        proxy = _select_clean_proxy(platform, preferred_proxy_ids=pref_proxies, excluded_ips=excluded_ips)
        if proxy is None:
            raise RuntimeError("PRE_TARGET_NO_CLEAN_PROXY:没有可用的干净代理节点")

        draft_probe_id = f"pf_pre_{attempt_id[-6:]}"
        try:
            proxy = _resolve_proxy_exit_ip_for_preflight(proxy, draft_probe_id)
        except Exception as exc:
            raise RuntimeError(f"PRE_TARGET_PROXY_FAIL:{exc}") from exc

        exit_ip = str(proxy.get("exit_ip") or "").strip()
        subnet24 = ipguard_gate.compute_subnet24(exit_ip)
        asn = int(proxy.get("ipguard_asn") or 0)
        supplier = str(proxy.get("group_name") or proxy.get("name") or "")

        country = str(opts.get("country_code") or proxy.get("country") or "US").upper()
        persona = reg_resources.generate_persona(
            country_code=country,
            timezone=str(proxy.get("timezone") or "") or None,
            persist=True,
        )

        # Acquire email & phone if pool resources exist or explicitly required
        require_email = bool(opts.get("require_email", False))
        require_phone = bool(opts.get("require_phone", False))
        email_id_opt = str(opts.get("email_id") or "")
        phone_id_opt = str(opts.get("phone_id") or "")
        defs_snapshot = profile_defaults.get_profile_defaults()

        with db.session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            profile_id = _create_draft_profile(
                conn,
                task=task,
                proxy=proxy,
                persona=persona,
                email_row=None,
                phone_row=None,
                defaults=defs_snapshot,
            )
            lease_row = ipguard_gate.acquire_exit_ip_lease(
                exit_ip,
                profile_id,
                task_id=task_id,
                platform=platform,
                ttl_sec=max(600, int(task.get("takeover_timeout_sec") or 300) + 300),
                supplier=supplier,
                asn=asn,
                conn=conn,
            )
            lease_token = str(lease_row.get("lease_token") or "")
            email_row = reg_resources.acquire_email(
                email_id=email_id_opt, profile_id=profile_id, platform=platform, conn=conn
            )
            if require_email and email_row is None:
                raise RuntimeError("PRE_TARGET_NO_EMAIL:邮箱原料库无可用邮箱")
            phone_row = reg_resources.acquire_phone(
                phone_id=phone_id_opt,
                country_code=country,
                profile_id=profile_id,
                platform=platform,
                conn=conn,
            )
            if require_phone and phone_row is None:
                raise RuntimeError("PRE_TARGET_NO_PHONE:接码号码池无可用号码")

            if email_row or phone_row:
                conn.execute(
                    "UPDATE profiles SET email_otp_address=?, sms_phone=?, updated_at=? WHERE id=?",
                    (
                        str((email_row or {}).get("email") or ""),
                        str((phone_row or {}).get("phone") or ""),
                        db.now(),
                        profile_id,
                    ),
                )
            conn.execute(
                "UPDATE reg_attempts SET profile_id=?, proxy_id=?, exit_ip=?, subnet24=?, "
                "email_id=?, phone_id=?, persona_id=?, status='running', updated_at=? WHERE id=?",
                (
                    profile_id,
                    proxy["id"],
                    exit_ip,
                    subnet24,
                    email_row["id"] if email_row else None,
                    phone_row["id"] if phone_row else None,
                    persona["id"],
                    db.now(),
                    attempt_id,
                ),
            )

        profile_dir = (config.PROFILES_DIR / profile_id).resolve()
        launcher.launch(
            profile_id,
            actor="reg_orchestrator",
            background=True,
            temporary_headless=bool(opts.get("headless", False)),
            registration_mode=True,
        )
        browser_started = True

        password = str(opts.get("password") or persona.get("password_suggestion") or vault.generate_password(18))
        username = str((email_row or {}).get("email") or persona.get("username_hint") or f"user_{profile_id[-5:]}")
        start_url = str(opts.get("start_url") or template.get("start_url") or "about:blank")
        ctx: dict[str, str] = {
            "start_url": start_url,
            "email": str((email_row or {}).get("email") or f"{persona['username_hint']}@example.com"),
            "password": password,
            "first_name": str(persona["first_name"]),
            "last_name": str(persona["last_name"]),
            "full_name": str(persona["full_name"]),
            "username": username,
            "phone": str((phone_row or {}).get("phone") or ""),
            "birth_date": str(persona.get("birth_date") or ""),
            "email_otp": "",
            "sms_otp": "",
        }
        domain_hints = tuple(
            h for h in (urlsplit(start_url).hostname or "", platform) if h
        )
        cutoff_ts = time.time() - 30.0
        steps = list(template.get("steps") or [])

        for idx, step in enumerate(steps):
            pause_ev.wait()
            if cancel_ev.is_set():
                raise InterruptedError("任务已取消")
            if not isinstance(step, dict):
                continue

            action = str(step.get("action") or "").strip().lower()
            step_label = f"{idx + 1}:{action}"
            _append_trace(attempt_id, step_label, "start")

            # Always check for challenge before proceeding with form actions
            ch = _detect_challenge(profile_dir, template.get("challenge_hints"))
            if ch is not None:
                captcha_triggered = True
                kind, reason = ch
                if not target_reached:
                    ipguard_gate.mark_exit_ip_target_reached(exit_ip, lease_token, profile_id=profile_id)
                    target_reached = True
                    with db.session() as conn:
                        conn.execute("UPDATE reg_attempts SET target_reached=1, updated_at=? WHERE id=?", (db.now(), attempt_id))

                shot_path = _capture_evidence_png(profile_dir, attempt_id, f"takeover_{kind}")
                tk_id = f"rtk_{secrets.token_hex(6)}"
                timeout_sec = max(5, int(task.get("takeover_timeout_sec") or 300))
                expires_at = (datetime.now(timezone.utc) + timedelta(seconds=timeout_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")
                wait_ev = threading.Event()
                with _STATE_LOCK:
                    _TAKEOVER_WAITERS[tk_id] = {"event": wait_ev, "action": "", "note": "", "task_id": task_id}
                with db.session() as conn:
                    conn.execute(
                        """
                        INSERT INTO reg_takeovers(
                          id, attempt_id, task_id, profile_id, platform, exit_ip,
                          challenge_kind, reason, screenshot_path, status, expires_at, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
                        """,
                        (tk_id, attempt_id, task_id, profile_id, platform, exit_ip, kind, reason, shot_path, expires_at, db.now()),
                    )
                    conn.execute(
                        "UPDATE reg_attempts SET status='awaiting_takeover', track_used='human_takeover', "
                        "evidence_path=?, updated_at=? WHERE id=?",
                        (shot_path, db.now(), attempt_id),
                    )
                track_used = "human_takeover"
                db.log("reg.takeover_created", tk_id, {"attempt_id": attempt_id, "kind": kind, "profile_id": profile_id})

                # NEVER click or solve CAPTCHA; strictly wait for operator resume / abandon / timeout
                signaled = wait_ev.wait(timeout=timeout_sec)
                with _STATE_LOCK:
                    waiter_info = _TAKEOVER_WAITERS.pop(tk_id, {})
                tk_action = str(waiter_info.get("action") or "")

                if not signaled or tk_action != "resume":
                    if not signaled:
                        with db.session() as conn:
                            conn.execute(
                                "UPDATE reg_takeovers SET status='timeout', resolved_at=? WHERE id=? AND status='pending'",
                                (db.now(), tk_id),
                            )
                        attr_code = "TAKEOVER_TIMEOUT"
                    elif tk_action == "abandon":
                        attr_code = f"CAPTCHA_{kind.upper()}" if kind in ("turnstile", "arkose", "datadome", "hcaptcha", "recaptcha") else "TAKEOVER_ABANDONED"
                    else:
                        attr_code = "TAKEOVER_ABANDONED"
                    fail_shot = _capture_evidence_png(profile_dir, attempt_id, f"fail_{attr_code.lower()}") or shot_path
                    raise RuntimeError(f"{attr_code}:{reason}:{fail_shot}")

                with db.session() as conn:
                    conn.execute(
                        "UPDATE reg_attempts SET status='running', updated_at=? WHERE id=?",
                        (db.now(), attempt_id),
                    )
                _append_trace(
                    attempt_id,
                    step_label,
                    "resumed_after_takeover",
                    action=action,
                )
                if action == "check_challenge":
                    continue

            if action == "check_challenge":
                _append_trace(attempt_id, step_label, "clear", action=action)
                continue

            if action == "navigate":
                url = _render_value(step.get("url") or start_url, ctx)
                cdp.navigate(profile_dir, url)
                if not target_reached:
                    ipguard_gate.mark_exit_ip_target_reached(exit_ip, lease_token, profile_id=profile_id)
                    target_reached = True
                    with db.session() as conn:
                        conn.execute("UPDATE reg_attempts SET target_reached=1, updated_at=? WHERE id=?", (db.now(), attempt_id))
                _append_trace(attempt_id, step_label, "ok", url, action=action, url=url)
                continue

            if action == "wait":
                if step.get("selector"):
                    cdp.wait_for(profile_dir, selector=str(step["selector"]), timeout=float(step.get("timeout") or 15.0))
                else:
                    time.sleep(min(10.0, max(0.05, float(step.get("seconds") or 0.5))))
                _append_trace(attempt_id, step_label, "ok", action=action, selector=str(step.get("selector") or ""))
                continue

            if action in ("click_human", "type_human"):
                if not target_reached:
                    ipguard_gate.mark_exit_ip_target_reached(exit_ip, lease_token, profile_id=profile_id)
                    target_reached = True
                    with db.session() as conn:
                        conn.execute("UPDATE reg_attempts SET target_reached=1, updated_at=? WHERE id=?", (db.now(), attempt_id))

                selector = str(step.get("selector") or "").strip()
                raw_tpl_val = str(step.get("value") or "")
                val = _render_value(raw_tpl_val, ctx) if action == "type_human" else ""
                used_selector = selector

                def _exec_primary_or_fallback(sel: str) -> str:
                    nonlocal track_used
                    try:
                        if action == "click_human":
                            cdp.click(profile_dir, sel, humanize_input=True)
                        else:
                            cdp.fill(profile_dir, sel, val, humanize_input=True)
                            if step.get("submit"):
                                cdp.press_key(profile_dir, "Enter", humanize_input=True)
                        return "" if _is_ephemeral_selector(sel) else sel
                    except Exception:
                        # Track 2: offline semantic DOM / optional LLM fallback via cdp.snapshot()
                        fb_live, fb_durable, fb_track = _track2_side_agent_find_selector(profile_dir, step)
                        if not fb_live:
                            raise
                        track_used = fb_track
                        with db.session() as conn:
                            conn.execute(
                                "UPDATE reg_attempts SET track_used=?, updated_at=? WHERE id=?",
                                (track_used, db.now(), attempt_id),
                            )
                        if action == "click_human":
                            cdp.click(profile_dir, fb_live, humanize_input=True)
                        else:
                            cdp.fill(profile_dir, fb_live, val, humanize_input=True)
                            if step.get("submit"):
                                cdp.press_key(profile_dir, "Enter", humanize_input=True)
                        if fb_durable and not _is_ephemeral_selector(fb_durable):
                            return fb_durable
                        return "" if _is_ephemeral_selector(fb_live) else fb_live

                if selector:
                    used_selector = _exec_primary_or_fallback(selector)
                else:
                    fb_live, fb_durable, fb_track = _track2_side_agent_find_selector(profile_dir, step)
                    if not fb_live:
                        raise RuntimeError(f"FORM_VALIDATION_FAIL:无法定位步骤 {step_label} 目标控件")
                    track_used = fb_track
                    used_selector = _exec_primary_or_fallback(fb_live)
                    if fb_durable and not _is_ephemeral_selector(fb_durable):
                        used_selector = fb_durable
                _append_trace(
                    attempt_id,
                    step_label,
                    "ok",
                    action=action,
                    selector=used_selector,
                    intent=str(step.get("intent") or step.get("label") or ""),
                    value=raw_tpl_val if action == "type_human" else "",
                )
                continue

            if action == "select":
                selector = str(step.get("selector") or "").strip()
                raw_tpl_val = str(step.get("value") or "")
                val = _render_value(raw_tpl_val, ctx)
                if selector:
                    cdp.evaluate(
                        profile_dir,
                        f"(() => {{ const el = document.querySelector({json.dumps(selector)}); "
                        f"if (!el) return false; el.value = {json.dumps(val)}; "
                        f"el.dispatchEvent(new Event('change', {{bubbles:true}})); return true; }})()",
                    )
                _append_trace(
                    attempt_id,
                    step_label,
                    "ok",
                    action=action,
                    selector=selector,
                    intent=str(step.get("intent") or ""),
                    value=raw_tpl_val,
                )
                continue

            if action == "fetch_email_otp":
                if email_row is None:
                    raise RuntimeError("EMAIL_OTP_TIMEOUT:未分配邮箱资源")
                otp_res = reg_resources.fetch_email_otp(
                    email_row["id"],
                    domain_hints=domain_hints,
                    expected_len=int(step.get("expected_len") or 6),
                    cutoff_ts=cutoff_ts,
                    timeout_sec=float(step.get("timeout") or 30.0),
                    poll_interval=float(step.get("poll_interval") or 1.0),
                )
                ctx["email_otp"] = str(otp_res["code"])
                if step.get("selector"):
                    cdp.fill(profile_dir, str(step["selector"]), ctx["email_otp"], humanize_input=True)
                _append_trace(
                    attempt_id,
                    step_label,
                    "ok",
                    "email_otp_received",
                    action=action,
                    selector=str(step.get("selector") or ""),
                    expected_len=int(step.get("expected_len") or 6),
                )
                continue

            if action == "fetch_sms_otp":
                if phone_row is None:
                    raise RuntimeError("SMS_OTP_TIMEOUT:未分配接码号码")
                sms_res = reg_resources.fetch_sms_otp(
                    phone_row["id"],
                    domain_hints=domain_hints,
                    expected_len=int(step.get("expected_len") or 6),
                    timeout_sec=float(step.get("timeout") or 30.0),
                    poll_interval=float(step.get("poll_interval") or 1.0),
                )
                ctx["sms_otp"] = str(sms_res["code"])
                if step.get("selector"):
                    cdp.fill(profile_dir, str(step["selector"]), ctx["sms_otp"], humanize_input=True)
                _append_trace(
                    attempt_id,
                    step_label,
                    "ok",
                    "sms_otp_received",
                    action=action,
                    selector=str(step.get("selector") or ""),
                    expected_len=int(step.get("expected_len") or 6),
                )
                continue

            if action == "assert_success":
                snap = cdp.snapshot(profile_dir, max_elements=60, include_text=True)
                cur_url = str(snap.get("url") or "").lower()
                cur_text = str(snap.get("text") or "").lower()
                url_sub = str(step.get("url_contains") or "").strip().lower()
                txt_sub = str(step.get("text_contains") or "").strip().lower()
                ok_url = (not url_sub) or (url_sub in cur_url)
                ok_txt = (not txt_sub) or (txt_sub in cur_text)
                if not ok_url and not ok_txt:
                    # Also allow any template success hint
                    hints = [str(h).lower() for h in (template.get("success_hints") or []) if h]
                    if not any(h in cur_url or h in cur_text for h in hints):
                        raise RuntimeError(f"FORM_VALIDATION_FAIL:未检测到注册成功标志 ({cur_url[:80]})")
                _append_trace(
                    attempt_id,
                    step_label,
                    "ok",
                    action=action,
                    url_contains=str(step.get("url_contains") or ""),
                    text_contains=str(step.get("text_contains") or ""),
                )

        # Verified registration success -> atomic writeback to vault_items, profiles, ledger, resources
        pw_enc = secret_store.encrypt(password)
        finished_at = db.now()
        with db.session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            vault.upsert_vault_item(
                conn,
                profile_id=profile_id,
                platform=platform,
                username=username,
                title=f"{platform} · {username}",
                site_url=start_url,
                password_enc=pw_enc,
                notes=f"Auto-registered via task {task_id}",
                ts=finished_at,
            )
            conn.execute(
                """
                UPDATE profiles
                   SET status = 'ready',
                       account_username = ?,
                       account_password = ?,
                       social_platform = ?,
                       bound_exit_ip = ?,
                       updated_at = ?
                 WHERE id = ?
                """,
                (username, pw_enc, platform, exit_ip, finished_at, profile_id),
            )
            ipguard_gate.lock_exit_ip_permanent(
                exit_ip,
                profile_id,
                platform,
                account_hint=username,
                lease_token=lease_token,
                conn=conn,
            )
            if email_row is not None:
                reg_resources.consume_email(email_row["id"], profile_id=profile_id, platform=platform, conn=conn)
            if phone_row is not None:
                reg_resources.consume_phone(phone_row["id"], profile_id=profile_id, platform=platform, conn=conn)
            conn.execute(
                "UPDATE reg_attempts SET status='completed', track_used=?, attribution_code='SUCCESS', "
                "finished_at=?, updated_at=? WHERE id=?",
                (track_used, finished_at, finished_at, attempt_id),
            )
            conn.execute(
                "UPDATE reg_tasks SET succeeded_count=succeeded_count+1, updated_at=? WHERE id=?",
                (finished_at, task_id),
            )

        _record_attribution_best_effort(
            attempt_id=attempt_id,
            platform=platform,
            template_key=template["key"],
            exit_ip=exit_ip,
            subnet24=subnet24,
            asn=asn,
            supplier=supplier,
            outcome="success",
            attribution_code="SUCCESS",
            captcha_triggered=captcha_triggered,
            track_used=track_used,
            duration_ms=int((time.monotonic() - t_start) * 1000),
        )
        if track_used in ("side_agent_dom", "side_agent_llm") and bool(opts.get("auto_distill")):
            try:
                reg_templates.distill_sop_from_trace(attempt_id=attempt_id)
            except Exception:  # noqa: BLE001
                pass
        return True, exit_ip, False

    except Exception as exc:  # noqa: BLE001
        raw_msg = str(exc)
        attr_code = "FORM_VALIDATION_FAIL"
        err_detail = raw_msg
        if ":" in raw_msg and re.match(r"^[A-Z0-9_]+$", raw_msg.split(":", 1)[0]):
            attr_code, _, err_detail = raw_msg.partition(":")
        elif isinstance(exc, TimeoutError) or "TIMEOUT" in raw_msg.upper():
            attr_code = "EMAIL_OTP_TIMEOUT" if "邮箱" in raw_msg else ("SMS_OTP_TIMEOUT" if "短信" in raw_msg else "TAKEOVER_TIMEOUT")
        elif not target_reached:
            attr_code = "PRE_TARGET_BROWSER_FAIL" if browser_started else "PRE_TARGET_PROXY_FAIL"

        shot_path = _capture_evidence_png(profile_dir, attempt_id, f"fail_{attr_code.lower()}") if (profile_dir and browser_started) else ""
        finished_at = db.now()
        with db.session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if exit_ip and lease_token:
                if target_reached:
                    ipguard_gate.quarantine_exit_ip(
                        exit_ip,
                        lease_token=lease_token,
                        profile_id=profile_id,
                        reason=err_detail[:180],
                        attribution_code=attr_code,
                        conn=conn,
                    )
                else:
                    ipguard_gate.release_exit_ip_pre_target(
                        exit_ip,
                        lease_token=lease_token,
                        profile_id=profile_id,
                        reason=err_detail[:180],
                        attribution_code=attr_code,
                        conn=conn,
                    )
            if email_row is not None:
                reg_resources.release_email(email_row["id"], conn=conn)
            if phone_row is not None:
                cd_sec = 1800 if "PHONE" in attr_code else 0
                reg_resources.release_phone(phone_row["id"], cooldown_sec=cd_sec, conn=conn)
            conn.execute(
                "UPDATE reg_attempts SET status=?, attribution_code=?, error_message=?, "
                "evidence_path=COALESCE(NULLIF(?, ''), evidence_path), finished_at=?, updated_at=? WHERE id=?",
                (
                    "cancelled" if cancel_ev.is_set() else "failed",
                    attr_code,
                    err_detail[:400],
                    shot_path,
                    finished_at,
                    finished_at,
                    attempt_id,
                ),
            )
            conn.execute(
                "UPDATE reg_tasks SET failed_count=failed_count+1, updated_at=? WHERE id=?",
                (finished_at, task_id),
            )

        _record_attribution_best_effort(
            attempt_id=attempt_id,
            platform=platform,
            template_key=template["key"],
            exit_ip=exit_ip,
            subnet24=subnet24,
            asn=asn,
            supplier=supplier,
            outcome="failure",
            attribution_code=attr_code,
            captcha_triggered=captcha_triggered,
            track_used=track_used,
            duration_ms=int((time.monotonic() - t_start) * 1000),
        )
        retryable = bool(
            not cancel_ev.is_set()
            and exit_ip
            and attr_code not in ("PRE_TARGET_NO_CLEAN_PROXY", "PRE_TARGET_NO_EMAIL", "PRE_TARGET_NO_PHONE")
        )
        return False, exit_ip, retryable

    finally:
        if browser_started and profile_id:
            try:
                launcher.stop(profile_id)
            except Exception:  # noqa: BLE001
                pass
        with _STATE_LOCK:
            _ACTIVE_ATTEMPT_IDS.discard(attempt_id)


def _run_task_worker(task_id: str) -> None:
    try:
        with db.session() as conn:
            t_row = conn.execute("SELECT * FROM reg_tasks WHERE id=?", (task_id,)).fetchone()
            if t_row is None:
                return
            task = _serialize_task(t_row)
            if task["status"] == "cancelled":
                return
            conn.execute("UPDATE reg_tasks SET status='running', updated_at=? WHERE id=?", (db.now(), task_id))

        template = get_template(task["template_key"]) or _normalize_template(_BUILTIN_TEMPLATES["generic_custom"])
        with _STATE_LOCK:
            pause_ev = _TASK_PAUSE_EVENTS.setdefault(task_id, threading.Event())
            if task["status"] != "paused":
                pause_ev.set()
            cancel_ev = _TASK_CANCEL_EVENTS.setdefault(task_id, threading.Event())

        target_count = max(1, int(task["target_count"]))
        max_conc = max(1, min(int(task["max_concurrency"]), MAX_REG_CONCURRENCY))
        auto_retry = bool(task["auto_retry_clean_ip"])
        max_total_attempts = target_count * (3 if auto_retry else 1)

        excluded_ips: set[str] = set()
        excl_lock = threading.Lock()
        succeeded = 0
        launched_attempts = 0
        in_flight: list[Any] = []

        while not cancel_ev.is_set():
            pause_ev.wait()
            if cancel_ev.is_set():
                break

            done_futs = [f for f in in_flight if f.done()]
            for f in done_futs:
                in_flight.remove(f)
                try:
                    ok, used_ip, _retryable = f.result()
                    if ok:
                        succeeded += 1
                    elif used_ip:
                        with excl_lock:
                            excluded_ips.add(used_ip)
                except Exception:  # noqa: BLE001
                    pass

            if succeeded >= target_count:
                if not in_flight:
                    break
                time.sleep(0.05)
                continue

            needed_slots = min(max_conc - len(in_flight), target_count - succeeded)
            if needed_slots > 0 and launched_attempts < max_total_attempts:
                for _ in range(needed_slots):
                    if launched_attempts >= max_total_attempts or cancel_ev.is_set():
                        break
                    launched_attempts += 1
                    idx = launched_attempts
                    with excl_lock:
                        excl_snapshot = set(excluded_ips)
                    fut = _EXECUTOR.submit(
                        _run_single_attempt,
                        task,
                        template,
                        idx,
                        excl_snapshot,
                        pause_ev=pause_ev,
                        cancel_ev=cancel_ev,
                    )
                    in_flight.append(fut)
            elif not in_flight:
                break
            else:
                time.sleep(0.05)

        for f in in_flight:
            try:
                ok, _, _ = f.result()
                if ok:
                    succeeded += 1
            except Exception:  # noqa: BLE001
                pass

        with db.session() as conn:
            cur = conn.execute("SELECT status, succeeded_count FROM reg_tasks WHERE id=?", (task_id,)).fetchone()
            if cur is not None and cur["status"] != "cancelled":
                final_st = "completed" if int(cur["succeeded_count"] or 0) > 0 or succeeded > 0 else "failed"
                conn.execute(
                    "UPDATE reg_tasks SET status=?, updated_at=? WHERE id=?",
                    (final_st, db.now(), task_id),
                )
    finally:
        with _STATE_LOCK:
            _ACTIVE_TASK_IDS.discard(task_id)
            _TASK_PAUSE_EVENTS.pop(task_id, None)
            _TASK_CANCEL_EVENTS.pop(task_id, None)


def create_and_start_task(
    *,
    name: str,
    platform: str,
    template_key: str,
    target_count: int = 1,
    max_concurrency: int = 2,
    auto_retry_clean_ip: bool = True,
    takeover_timeout_sec: int = 300,
    options: dict[str, Any] | None = None,
    start_async: bool = True,
) -> dict[str, Any]:
    clean_name = str(name or "").strip()[:120] or f"Reg-{platform}"
    clean_plat = str(platform or "custom").strip().lower()[:64] or "custom"
    clean_tkey = str(template_key or "generic_custom").strip()
    if get_template(clean_tkey) is None:
        raise ValueError(f"未找到注册 SOP 模板：{clean_tkey}")
    eff_target = max(1, min(int(target_count or 1), 100))
    eff_conc = max(1, min(int(max_concurrency or 2), MAX_REG_CONCURRENCY))
    eff_timeout = max(5, min(int(takeover_timeout_sec or 300), 3600))
    eff_opts = dict(options) if isinstance(options, dict) else {}

    tid = f"rtask_{secrets.token_hex(6)}"
    now = db.now()
    with db.session() as conn:
        conn.execute(
            """
            INSERT INTO reg_tasks(
              id, name, platform, template_key, target_count, max_concurrency,
              auto_retry_clean_ip, takeover_timeout_sec, options_json, status,
              succeeded_count, failed_count, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', 0, 0, ?, ?)
            """,
            (
                tid,
                clean_name,
                clean_plat,
                clean_tkey,
                eff_target,
                eff_conc,
                1 if auto_retry_clean_ip else 0,
                eff_timeout,
                json.dumps(eff_opts, ensure_ascii=False),
                now,
                now,
            ),
        )
        row = conn.execute("SELECT * FROM reg_tasks WHERE id=?", (tid,)).fetchone()

    with _STATE_LOCK:
        _ACTIVE_TASK_IDS.add(tid)
        ev = threading.Event()
        ev.set()
        _TASK_PAUSE_EVENTS[tid] = ev
        _TASK_CANCEL_EVENTS[tid] = threading.Event()

    if start_async:
        threading.Thread(
            target=_run_task_worker,
            args=(tid,),
            name=f"reg-task-{tid}",
            daemon=True,
        ).start()
    else:
        _run_task_worker(tid)
        with db.session() as conn:
            row = conn.execute("SELECT * FROM reg_tasks WHERE id=?", (tid,)).fetchone()

    db.log("reg.task_create", tid, {"platform": clean_plat, "template_key": clean_tkey, "target_count": eff_target})
    return _serialize_task(row) if row else {"id": tid}


def get_attribution_summary(*, platform: str = "", limit: int = 50) -> dict[str, Any]:
    """Query structured registration attribution via ``reg_attribution``."""
    return reg_attribution.query_report(platform=platform, limit=limit)

"""Generic schema-driven custom template builder & SOP distillation from successful recovery traces."""

from __future__ import annotations

import json
import re
from typing import Any

from .. import db

GENERIC_CUSTOM_TEMPLATE: dict[str, Any] = {
    "key": "generic_custom",
    "platform": "custom",
    "vertical": "custom",
    "label": "Generic Web Registration SOP",
    "start_url": "about:blank",
    "steps": [
        {"action": "navigate", "url": "{start_url}"},
        {"action": "check_challenge"},
        {
            "action": "type_human",
            "selector": "input[type='email'], input[name*='email' i]",
            "value": "{email}",
            "intent": "email",
        },
        {
            "action": "type_human",
            "selector": "input[type='password'], input[name*='pass' i]",
            "value": "{password}",
            "intent": "password",
        },
        {
            "action": "click_human",
            "selector": "button[type='submit'], input[type='submit']",
            "intent": "submit continue create",
        },
        {"action": "check_challenge"},
        {"action": "assert_success", "url_contains": "success", "text_contains": "welcome"},
    ],
    "challenge_hints": ["captcha", "turnstile", "verify you are human"],
    "success_hints": ["welcome", "dashboard", "account created", "success"],
    "distilled": 0,
}

_VALID_ACTIONS = frozenset(
    {
        "navigate",
        "wait",
        "click_human",
        "type_human",
        "select",
        "fetch_email_otp",
        "fetch_sms_otp",
        "check_challenge",
        "assert_success",
    }
)


def build_custom_template(
    *,
    key: str,
    platform: str = "custom",
    label: str = "",
    start_url: str,
    steps: list[dict[str, Any]] | None = None,
    challenge_hints: list[str] | None = None,
    success_hints: list[str] | None = None,
) -> dict[str, Any]:
    clean_key = re.sub(r"[^a-zA-Z0-9_.-]+", "_", str(key or "").strip())[:80]
    if not clean_key:
        raise ValueError("模板 key 不能为空")
    clean_steps = steps if isinstance(steps, list) and steps else list(GENERIC_CUSTOM_TEMPLATE["steps"])
    normalized_steps: list[dict[str, Any]] = []
    for st in clean_steps:
        if not isinstance(st, dict):
            continue
        act = str(st.get("action") or "").strip().lower()
        if act not in _VALID_ACTIONS:
            continue
        normalized_steps.append(dict(st, action=act))
    if not normalized_steps:
        raise ValueError("自定义模板至少需要 1 个有效步骤")
    return {
        "key": clean_key,
        "platform": str(platform or "custom").strip().lower()[:64] or "custom",
        "vertical": "custom",
        "label": str(label or clean_key).strip()[:160],
        "start_url": str(start_url or "about:blank").strip()[:1024],
        "steps": normalized_steps,
        "challenge_hints": list(challenge_hints or GENERIC_CUSTOM_TEMPLATE["challenge_hints"]),
        "success_hints": list(success_hints or GENERIC_CUSTOM_TEMPLATE["success_hints"]),
        "distilled": 0,
    }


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


def _pick_durable_selector(entry: dict[str, Any]) -> str:
    for key in ("durable_selector", "selector"):
        val = str(entry.get(key) or "").strip()
        if val and not _is_ephemeral_selector(val):
            return val
    return ""


def _steps_from_trace(trace_items: list[dict[str, Any]], *, fallback_start_url: str) -> list[dict[str, Any]]:
    steps: list[dict[str, Any]] = []
    for entry in trace_items:
        if not isinstance(entry, dict):
            continue
        status = str(entry.get("status") or "").strip().lower()
        if status and status not in ("ok", "clear", "resumed_after_takeover"):
            continue
        raw_step = str(entry.get("step") or "")
        action = raw_step.split(":", 1)[1].strip().lower() if ":" in raw_step else raw_step.strip().lower()
        if action not in _VALID_ACTIONS:
            continue
        step_obj: dict[str, Any] = {"action": action}
        if action == "navigate":
            url = str(entry.get("url") or entry.get("detail") or fallback_start_url or "{start_url}").strip()
            step_obj["url"] = url or "{start_url}"
        elif action in ("click_human", "type_human", "select"):
            durable_sel = _pick_durable_selector(entry)
            if durable_sel:
                step_obj["selector"] = durable_sel
            if entry.get("intent"):
                step_obj["intent"] = str(entry["intent"])
            if action in ("type_human", "select") and entry.get("value"):
                step_obj["value"] = str(entry["value"])
            if not step_obj.get("selector") and not step_obj.get("intent"):
                step_obj["intent"] = "continue" if action == "click_human" else "input"
        elif action in ("fetch_email_otp", "fetch_sms_otp"):
            durable_sel = _pick_durable_selector(entry)
            if durable_sel:
                step_obj["selector"] = durable_sel
            step_obj["expected_len"] = int(entry.get("expected_len") or 6)
        elif action == "assert_success":
            if entry.get("url_contains"):
                step_obj["url_contains"] = str(entry["url_contains"])
            if entry.get("text_contains"):
                step_obj["text_contains"] = str(entry["text_contains"])
        steps.append(step_obj)

    if not steps:
        steps = list(GENERIC_CUSTOM_TEMPLATE["steps"])
    if not any(s["action"] == "check_challenge" for s in steps):
        steps.insert(min(1, len(steps)), {"action": "check_challenge"})
    if not any(s["action"] == "assert_success" for s in steps):
        steps.append({"action": "assert_success", "text_contains": "welcome"})
    return steps


def _is_valid_start_url(val: Any) -> str:
    s = str(val or "").strip()
    if not s or s.lower() == "about:blank":
        return ""
    return s


def _extract_navigate_url_from_trace(trace_items: list[dict[str, Any]]) -> str:
    for entry in trace_items:
        if not isinstance(entry, dict):
            continue
        raw_step = str(entry.get("step") or "")
        action = str(
            entry.get("action")
            or (raw_step.split(":", 1)[1] if ":" in raw_step else raw_step)
        ).strip().lower()
        if action != "navigate":
            continue
        for cand in (entry.get("url"), entry.get("detail")):
            text = str(cand or "").strip()
            if text.startswith(("http://", "https://")):
                return text
            m = re.search(r"https?://[^\s'\"<>]+", text)
            if m:
                return m.group(0)
    return ""


def distill_sop_from_trace(
    *,
    attempt_id: str = "",
    trace: list[dict[str, Any]] | None = None,
    key: str = "",
    platform: str = "",
    vertical: str = "custom",
    label: str = "",
    start_url: str = "",
    challenge_hints: list[str] | None = None,
    success_hints: list[str] | None = None,
) -> dict[str, Any]:
    """Distill a reusable deterministic SOP template from a successful Side-Agent trace and save to ``reg_templates``."""
    trace_items: list[dict[str, Any]] = list(trace or [])
    base_platform = str(platform or "").strip().lower()
    base_url = _is_valid_start_url(start_url)
    base_key = str(key or "").strip()
    src_template_key = ""

    if attempt_id:
        with db.session() as conn:
            row = conn.execute(
                """
                SELECT a.id, a.status, a.trace_json, t.platform, t.template_key, t.options_json
                  FROM reg_attempts a
                  JOIN reg_tasks t ON t.id = a.task_id
                 WHERE a.id = ?
                """,
                (attempt_id.strip(),),
            ).fetchone()
        if row is None:
            raise KeyError(f"注册执行记录不存在：{attempt_id}")
        if not trace_items:
            try:
                parsed = json.loads(row["trace_json"] or "[]")
                if isinstance(parsed, list):
                    trace_items = parsed
            except ValueError:
                trace_items = []
        if not base_platform:
            base_platform = str(row["platform"] or "custom").strip().lower()
        src_template_key = str(row["template_key"] or "").strip()
        if not base_key:
            base_key = f"{src_template_key}_distilled"
        if not base_url:
            try:
                opts = json.loads(row["options_json"] or "{}")
                if isinstance(opts, dict):
                    base_url = _is_valid_start_url(opts.get("start_url"))
            except ValueError:
                pass
        if not base_url and src_template_key:
            from . import get_template
            src_tpl = get_template(src_template_key)
            if isinstance(src_tpl, dict):
                base_url = _is_valid_start_url(src_tpl.get("start_url"))

    if not base_url:
        base_url = _extract_navigate_url_from_trace(trace_items)

    clean_platform = base_platform or "custom"
    clean_key = re.sub(r"[^a-zA-Z0-9_.-]+", "_", base_key or f"{clean_platform}_distilled")[:80]
    eff_vertical = str(vertical or "custom").strip().lower()
    if eff_vertical not in ("ai", "social", "ecommerce", "custom"):
        eff_vertical = "custom"
    eff_label = str(label or f"{clean_platform.title()} Distilled SOP").strip()[:160]
    eff_url = base_url or "about:blank"
    steps = _steps_from_trace(trace_items, fallback_start_url=eff_url)
    ch = list(challenge_hints or GENERIC_CUSTOM_TEMPLATE["challenge_hints"])
    ok = list(success_hints or GENERIC_CUSTOM_TEMPLATE["success_hints"])
    now = db.now()

    with db.session() as conn:
        conn.execute(
            """
            INSERT INTO reg_templates(
              key, platform, vertical, label, start_url, steps_json,
              challenge_hints, success_hints, distilled, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
            ON CONFLICT(key) DO UPDATE SET
              platform = excluded.platform,
              vertical = excluded.vertical,
              label = excluded.label,
              start_url = excluded.start_url,
              steps_json = excluded.steps_json,
              challenge_hints = excluded.challenge_hints,
              success_hints = excluded.success_hints,
              distilled = 1,
              updated_at = excluded.updated_at
            """,
            (
                clean_key,
                clean_platform,
                eff_vertical,
                eff_label,
                eff_url,
                json.dumps(steps, ensure_ascii=False),
                json.dumps(ch, ensure_ascii=False),
                json.dumps(ok, ensure_ascii=False),
                now,
            ),
        )

    db.log("reg.template_distill", clean_key, {"attempt_id": attempt_id, "steps": len(steps)})
    return {
        "key": clean_key,
        "platform": clean_platform,
        "vertical": eff_vertical,
        "label": eff_label,
        "start_url": eff_url,
        "steps": steps,
        "challenge_hints": ch,
        "success_hints": ok,
        "distilled": True,
        "updated_at": now,
    }

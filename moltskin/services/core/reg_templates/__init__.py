"""Vertical SOP template registry, DB merge loader, custom builder & Side-Agent distillation."""

from __future__ import annotations

import json
from typing import Any

from .. import db
from .ai_services import AI_SERVICE_TEMPLATES
from .custom import GENERIC_CUSTOM_TEMPLATE, build_custom_template, distill_sop_from_trace
from .ecommerce_payment import ECOMMERCE_PAYMENT_TEMPLATES
from .social_content import SOCIAL_CONTENT_TEMPLATES

BUILTIN_TEMPLATES: dict[str, dict[str, Any]] = {
    **AI_SERVICE_TEMPLATES,
    **SOCIAL_CONTENT_TEMPLATES,
    **ECOMMERCE_PAYMENT_TEMPLATES,
    "generic_custom": GENERIC_CUSTOM_TEMPLATE,
}


def _normalize(row: dict[str, Any]) -> dict[str, Any]:
    def _parse_list(val: Any) -> list[Any]:
        if isinstance(val, list):
            return list(val)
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
        "steps": _parse_list(row.get("steps") if "steps" in row else row.get("steps_json")),
        "challenge_hints": _parse_list(row.get("challenge_hints")),
        "success_hints": _parse_list(row.get("success_hints")),
        "distilled": bool(int(row.get("distilled") or 0)),
        "updated_at": str(row.get("updated_at") or ""),
    }


def list_builtin_templates() -> list[dict[str, Any]]:
    return [_normalize(v) for v in BUILTIN_TEMPLATES.values()]


def get_builtin_template(key: str) -> dict[str, Any] | None:
    clean = str(key or "").strip()
    tpl = BUILTIN_TEMPLATES.get(clean)
    return _normalize(tpl) if tpl is not None else None


def get_template(key: str) -> dict[str, Any] | None:
    clean = str(key or "").strip()
    if not clean:
        return None
    with db.session() as conn:
        row = conn.execute("SELECT * FROM reg_templates WHERE key=?", (clean,)).fetchone()
    if row is not None:
        return _normalize(dict(row))
    return get_builtin_template(clean)


def list_templates(*, vertical: str = "") -> list[dict[str, Any]]:
    by_key: dict[str, dict[str, Any]] = {k: _normalize(v) for k, v in BUILTIN_TEMPLATES.items()}
    with db.session() as conn:
        rows = conn.execute("SELECT * FROM reg_templates ORDER BY updated_at DESC").fetchall()
    for r in rows:
        by_key[str(r["key"])] = _normalize(dict(r))
    items = list(by_key.values())
    if vertical:
        v_clean = vertical.strip().lower()
        items = [it for it in items if it.get("vertical") == v_clean]
    return items


__all__ = [
    "AI_SERVICE_TEMPLATES",
    "BUILTIN_TEMPLATES",
    "ECOMMERCE_PAYMENT_TEMPLATES",
    "GENERIC_CUSTOM_TEMPLATE",
    "SOCIAL_CONTENT_TEMPLATES",
    "build_custom_template",
    "distill_sop_from_trace",
    "get_builtin_template",
    "get_template",
    "list_builtin_templates",
    "list_templates",
]

"""Structured registration attribution recorder, multi-dimension aggregator, and CSV exporter."""

from __future__ import annotations

import csv
from datetime import datetime, timedelta, timezone
import io
import secrets
import sqlite3
from typing import Any

from . import db

ATTRIBUTION_CODES = frozenset(
    {
        "SUCCESS",
        "PRE_TARGET_PROXY_FAIL",
        "PRE_TARGET_BROWSER_FAIL",
        "CAPTCHA_CLOUDFLARE",
        "CAPTCHA_ARKOSE",
        "CAPTCHA_DATADOME",
        "CAPTCHA_HCAPTCHA",
        "CAPTCHA_RECAPTCHA",
        "PHONE_RISK_REJECT",
        "EMAIL_OTP_TIMEOUT",
        "SMS_OTP_TIMEOUT",
        "ACCOUNT_SUSPENDED",
        "TAKEOVER_TIMEOUT",
        "TAKEOVER_ABANDONED",
        "FORM_VALIDATION_FAIL",
    }
)

VALID_GROUP_BY = frozenset({"supplier", "subnet24", "asn", "platform", "template_key"})

_CHALLENGE_TO_CODE = {
    "turnstile": "CAPTCHA_CLOUDFLARE",
    "cloudflare": "CAPTCHA_CLOUDFLARE",
    "arkose": "CAPTCHA_ARKOSE",
    "datadome": "CAPTCHA_DATADOME",
    "hcaptcha": "CAPTCHA_HCAPTCHA",
    "recaptcha": "CAPTCHA_RECAPTCHA",
    "phone_verify": "PHONE_RISK_REJECT",
    "risk_gate": "ACCOUNT_SUSPENDED",
}


def normalize_attribution_code(raw_code: str, *, challenge_kind: str = "") -> str:
    code = str(raw_code or "").strip().upper()
    if code in ATTRIBUTION_CODES:
        return code
    if code == "CAPTCHA_TURNSTILE":
        return "CAPTCHA_CLOUDFLARE"
    ck = str(challenge_kind or "").strip().lower()
    if ck in _CHALLENGE_TO_CODE:
        return _CHALLENGE_TO_CODE[ck]
    if "TURNSTILE" in code or "CLOUDFLARE" in code:
        return "CAPTCHA_CLOUDFLARE"
    if "ARKOSE" in code:
        return "CAPTCHA_ARKOSE"
    if "DATADOME" in code:
        return "CAPTCHA_DATADOME"
    if "HCAPTCHA" in code:
        return "CAPTCHA_HCAPTCHA"
    if "RECAPTCHA" in code:
        return "CAPTCHA_RECAPTCHA"
    if "PHONE" in code:
        return "PHONE_RISK_REJECT"
    if "EMAIL_OTP" in code:
        return "EMAIL_OTP_TIMEOUT"
    if "SMS_OTP" in code:
        return "SMS_OTP_TIMEOUT"
    if "SUSPEND" in code or "RISK_GATE" in code:
        return "ACCOUNT_SUSPENDED"
    if "TIMEOUT" in code:
        return "TAKEOVER_TIMEOUT"
    if "ABANDON" in code:
        return "TAKEOVER_ABANDONED"
    if "PROXY" in code:
        return "PRE_TARGET_PROXY_FAIL"
    if "PRE_TARGET" in code or "BROWSER" in code:
        return "PRE_TARGET_BROWSER_FAIL"
    return "FORM_VALIDATION_FAIL"


def record_attempt_attribution(
    *,
    attempt_id: str,
    platform: str,
    template_key: str = "",
    exit_ip: str = "",
    subnet24: str = "",
    asn: int = 0,
    supplier: str = "",
    outcome: str = "failure",
    attribution_code: str = "FORM_VALIDATION_FAIL",
    captcha_triggered: bool = False,
    track_used: str = "primary_sop",
    duration_ms: int = 0,
    challenge_kind: str = "",
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    clean_outcome = "success" if str(outcome).strip().lower() == "success" else "failure"
    clean_code = "SUCCESS" if clean_outcome == "success" else normalize_attribution_code(
        attribution_code, challenge_kind=challenge_kind
    )
    rid = f"rattr_{secrets.token_hex(6)}"
    now = db.now()
    eff_captcha = 1 if (captcha_triggered or clean_code.startswith("CAPTCHA_")) else 0
    eff_dur = max(0, int(duration_ms or 0))
    eff_asn = max(0, int(asn or 0))
    eff_sup = str(supplier or "").strip()[:120]
    eff_sub = str(subnet24 or "").strip()[:32]
    eff_ip = str(exit_ip or "").strip()[:64]
    eff_plat = str(platform or "custom").strip().lower()[:64] or "custom"
    eff_tkey = str(template_key or "").strip()[:80]
    eff_track = str(track_used or "primary_sop").strip()[:32] or "primary_sop"

    def _insert(c: sqlite3.Connection) -> None:
        c.execute(
            """
            INSERT INTO reg_attribution(
              id, attempt_id, platform, template_key, exit_ip, subnet24, asn, supplier,
              outcome, attribution_code, captcha_triggered, track_used, duration_ms, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rid,
                attempt_id,
                eff_plat,
                eff_tkey,
                eff_ip,
                eff_sub,
                eff_asn,
                eff_sup,
                clean_outcome,
                clean_code,
                eff_captcha,
                eff_track,
                eff_dur,
                now,
            ),
        )

    if conn is not None:
        _insert(conn)
    else:
        with db.session() as own_conn:
            _insert(own_conn)

    return {
        "id": rid,
        "attempt_id": attempt_id,
        "platform": eff_plat,
        "template_key": eff_tkey,
        "exit_ip": eff_ip,
        "subnet24": eff_sub,
        "asn": eff_asn,
        "supplier": eff_sup,
        "outcome": clean_outcome,
        "attribution_code": clean_code,
        "captcha_triggered": bool(eff_captcha),
        "track_used": eff_track,
        "duration_ms": eff_dur,
        "created_at": now,
    }


record_event = record_attempt_attribution


def _fetch_rows(
    conn: sqlite3.Connection,
    *,
    platform: str | None = None,
    days: int | None = None,
    limit: int = 5000,
) -> list[sqlite3.Row]:
    clauses: list[str] = []
    params: list[Any] = []
    if platform and str(platform).strip():
        clauses.append("lower(platform) = ?")
        params.append(str(platform).strip().lower())
    if days is not None and int(days) > 0:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).isoformat()
        clauses.append("created_at >= ?")
        params.append(cutoff)
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    eff_limit = max(1, min(int(limit or 5000), 20000))
    return conn.execute(
        f"SELECT * FROM reg_attribution {where_sql} ORDER BY created_at DESC LIMIT ?",
        (*params, eff_limit),
    ).fetchall()


def _group_key_and_label(row: sqlite3.Row, group_by: str) -> tuple[str, str]:
    if group_by == "asn":
        asn_val = int(row["asn"] or 0)
        key = str(asn_val) if asn_val > 0 else "unknown"
        label = f"AS{asn_val}" if asn_val > 0 else "Unknown ASN"
        return key, label
    if group_by == "subnet24":
        val = str(row["subnet24"] or "").strip() or "unknown"
        return val, val
    if group_by == "platform":
        val = str(row["platform"] or "").strip() or "unknown"
        return val, val
    if group_by == "template_key":
        val = str(row["template_key"] or "").strip() or "unknown"
        return val, val
    val = str(row["supplier"] or "").strip() or "unknown"
    return val, val


def summarize_attribution(
    conn: sqlite3.Connection | None = None,
    *,
    group_by: str = "supplier",
    platform: str | None = None,
    days: int | None = None,
    limit: int = 5000,
) -> dict[str, Any]:
    dim = str(group_by or "supplier").strip().lower()
    if dim not in VALID_GROUP_BY:
        raise ValueError(f"不支持的归因聚合维度：{group_by}（可选：{', '.join(sorted(VALID_GROUP_BY))}）")

    if conn is None:
        with db.session() as own_conn:
            rows = _fetch_rows(own_conn, platform=platform, days=days, limit=limit)
    else:
        rows = _fetch_rows(conn, platform=platform, days=days, limit=limit)

    total = len(rows)
    succeeded = 0
    failed = 0
    captcha_triggers = 0
    total_dur = 0
    code_counts: dict[str, int] = {}
    buckets: dict[str, dict[str, Any]] = {}
    subnet_summary: dict[str, dict[str, int]] = {}

    for r in rows:
        is_ok = str(r["outcome"]) == "success"
        if is_ok:
            succeeded += 1
        else:
            failed += 1
        cap = int(r["captcha_triggered"] or 0) == 1
        if cap:
            captcha_triggers += 1
        dur = int(r["duration_ms"] or 0)
        total_dur += dur

        code = str(r["attribution_code"] or "UNKNOWN")
        code_counts[code] = code_counts.get(code, 0) + 1

        sub = str(r["subnet24"] or "").strip() or "unknown"
        sb = subnet_summary.setdefault(sub, {"total": 0, "completed": 0, "failed": 0})
        sb["total"] += 1
        sb["completed" if is_ok else "failed"] += 1

        gkey, glabel = _group_key_and_label(r, dim)
        b = buckets.get(gkey)
        if b is None:
            b = {
                "key": gkey,
                "label": glabel,
                "total_attempts": 0,
                "succeeded": 0,
                "failed": 0,
                "captcha_triggers": 0,
                "duration_sum_ms": 0,
                "code_counts": {},
            }
            buckets[gkey] = b
        b["total_attempts"] += 1
        b["succeeded" if is_ok else "failed"] += 1
        if cap:
            b["captcha_triggers"] += 1
        b["duration_sum_ms"] += dur
        b["code_counts"][code] = b["code_counts"].get(code, 0) + 1

    groups_out: list[dict[str, Any]] = []
    for b in buckets.values():
        btot = b["total_attempts"]
        bsuc = b["succeeded"]
        bcap = b["captcha_triggers"]
        cc_map: dict[str, int] = b["code_counts"]
        top_codes = [
            {"code": k, "count": v}
            for k, v in sorted(cc_map.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
        ]
        groups_out.append(
            {
                "key": b["key"],
                "label": b["label"],
                "total_attempts": btot,
                "succeeded": bsuc,
                "failed": b["failed"],
                "success_rate": round((bsuc / btot) * 100.0, 2) if btot else 0.0,
                "captcha_triggers": bcap,
                "captcha_rate": round((bcap / btot) * 100.0, 2) if btot else 0.0,
                "avg_duration_ms": round(b["duration_sum_ms"] / btot) if btot else 0,
                "top_codes": top_codes,
            }
        )

    groups_out.sort(key=lambda g: (-g["total_attempts"], g["success_rate"], g["key"]))
    codes_out = [
        {
            "code": c,
            "count": n,
            "share_pct": round((n / total) * 100.0, 2) if total else 0.0,
        }
        for c, n in sorted(code_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]

    summary = {
        "total_attempts": total,
        "succeeded": succeeded,
        "failed": failed,
        "success_rate": round((succeeded / total) * 100.0, 2) if total else 0.0,
        "captcha_triggers": captcha_triggers,
        "captcha_rate": round((captcha_triggers / total) * 100.0, 2) if total else 0.0,
        "avg_duration_ms": round(total_dur / total) if total else 0,
    }
    return {
        "group_by": dim,
        "summary": summary,
        "groups": groups_out,
        "codes": codes_out,
        # M3 compatibility fields
        "total_attempts": total,
        "succeeded": succeeded,
        "failed": failed,
        "success_rate": summary["success_rate"],
        "by_attribution_code": code_counts,
        "by_subnet24": subnet_summary,
    }


def _safe_csv_cell(val: Any) -> str:
    s = str(val if val is not None else "")
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def export_attribution_csv(
    conn: sqlite3.Connection | None = None,
    *,
    group_by: str = "supplier",
    platform: str | None = None,
    days: int | None = None,
) -> str:
    report = summarize_attribution(conn, group_by=group_by, platform=platform, days=days)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "group_by",
            "group_key",
            "total_attempts",
            "succeeded",
            "failed",
            "success_rate_pct",
            "captcha_triggers",
            "captcha_rate_pct",
            "avg_duration_ms",
            "top_codes",
        ]
    )
    for g in report["groups"]:
        top_str = ";".join(f"{item['code']}:{item['count']}" for item in g["top_codes"])
        writer.writerow(
            [
                _safe_csv_cell(report["group_by"]),
                _safe_csv_cell(g["key"]),
                g["total_attempts"],
                g["succeeded"],
                g["failed"],
                g["success_rate"],
                g["captcha_triggers"],
                g["captcha_rate"],
                g["avg_duration_ms"],
                _safe_csv_cell(top_str),
            ]
        )
    return buf.getvalue()


def query_report(
    *,
    platform: str = "",
    group_by: str = "supplier",
    days: int | None = None,
    limit: int = 5000,
) -> dict[str, Any]:
    return summarize_attribution(
        None,
        group_by=group_by,
        platform=platform or None,
        days=days,
        limit=limit,
    )

"""Registration resource pools: encrypted email/IMAP/OAuth mailboxes, extensible SMS OTP providers, and geo-consistent personas."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import email as std_email
from email.header import decode_header
from email.utils import parsedate_to_datetime
import imaplib
import json
import re
import secrets
import sqlite3
import time
from typing import Any, Protocol, runtime_checkable
import urllib.request

from . import db, email_oauth, email_otp, geoip, secret_store, sms_otp, vault

VALID_EMAIL_PROVIDERS = frozenset({"imap", "microsoft_graph", "webmail_profile"})
VALID_PHONE_PROVIDERS = frozenset({"webhook", "custom_api", "twilio", "plugin"})

_IMAP_HOST_DEFAULTS = {
    "gmail.com": ("imap.gmail.com", 993),
    "googlemail.com": ("imap.gmail.com", 993),
    "outlook.com": ("outlook.office365.com", 993),
    "hotmail.com": ("outlook.office365.com", 993),
    "live.com": ("outlook.office365.com", 993),
    "yahoo.com": ("imap.mail.yahoo.com", 993),
    "qq.com": ("imap.qq.com", 993),
    "163.com": ("imap.163.com", 993),
    "126.com": ("imap.126.com", 993),
    "zoho.com": ("imap.zoho.com", 993),
    "fastmail.com": ("imap.fastmail.com", 993),
}

_COUNTRY_LOCALE_DEFAULTS: dict[str, tuple[str, str]] = {
    "US": ("en-US", "America/New_York"),
    "GB": ("en-GB", "Europe/London"),
    "UK": ("en-GB", "Europe/London"),
    "CA": ("en-CA", "America/Toronto"),
    "AU": ("en-AU", "Australia/Sydney"),
    "DE": ("de-DE", "Europe/Berlin"),
    "FR": ("fr-FR", "Europe/Paris"),
    "JP": ("ja-JP", "Asia/Tokyo"),
    "SG": ("en-SG", "Asia/Singapore"),
    "HK": ("zh-HK", "Asia/Hong_Kong"),
    "TW": ("zh-TW", "Asia/Taipei"),
    "KR": ("ko-KR", "Asia/Seoul"),
    "NL": ("nl-NL", "Europe/Amsterdam"),
    "ES": ("es-ES", "Europe/Madrid"),
    "IT": ("it-IT", "Europe/Rome"),
    "BR": ("pt-BR", "America/Sao_Paulo"),
    "IN": ("en-IN", "Asia/Kolkata"),
}

_PERSONA_NAMES: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "US": (
        ("Liam", "Noah", "Ethan", "Lucas", "Mason", "Olivia", "Emma", "Ava", "Sophia", "Mia"),
        ("Miller", "Davis", "Wilson", "Moore", "Taylor", "Anderson", "Thomas", "Jackson", "White", "Harris"),
    ),
    "GB": (
        ("Oliver", "George", "Arthur", "Harry", "Leo", "Amelia", "Isla", "Freya", "Lily", "Grace"),
        ("Smith", "Jones", "Taylor", "Brown", "Williams", "Davies", "Evans", "Walker", "Wright", "Green"),
    ),
    "DE": (
        ("Lukas", "Leon", "Finn", "Jonas", "Felix", "Hannah", "Emilia", "Lina", "Mia", "Clara"),
        ("Mueller", "Schmidt", "Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker", "Hoffmann", "Koch"),
    ),
    "FR": (
        ("Lucas", "Hugo", "Gabriel", "Louis", "Jules", "Emma", "Jade", "Louise", "Alice", "Chloe"),
        ("Martin", "Bernard", "Thomas", "Petit", "Robert", "Richard", "Durand", "Dubois", "Moreau", "Laurent"),
    ),
    "JP": (
        ("Haruto", "Sota", "Ren", "Yuto", "Minato", "Hina", "Yui", "Aoi", "Sakura", "Mei"),
        ("Sato", "Suzuki", "Takahashi", "Tanaka", "Watanabe", "Ito", "Yamamoto", "Nakamura", "Kobayashi", "Kato"),
    ),
    "BR": (
        ("Miguel", "Arthur", "Gael", "Heitor", "Theo", "Helena", "Alice", "Laura", "Manuela", "Sophia"),
        ("Silva", "Santos", "Oliveira", "Souza", "Rodrigues", "Ferreira", "Alves", "Pereira", "Lima", "Gomes"),
    ),
}


def _ensure_immediate(conn: sqlite3.Connection) -> None:
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")


def _decode_mime_header(raw: str | None) -> str:
    if not raw:
        return ""
    parts: list[str] = []
    for chunk, charset in decode_header(raw):
        if isinstance(chunk, bytes):
            parts.append(chunk.decode(charset or "utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return "".join(parts).strip()


def _extract_email_body(msg: Any) -> str:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            ctype = (part.get_content_type() or "").lower()
            disp = (part.get("Content-Disposition") or "").lower()
            if "attachment" in disp:
                continue
            payload = part.get_payload(decode=True)
            if not isinstance(payload, bytes):
                continue
            charset = part.get_content_charset() or "utf-8"
            text = payload.decode(charset, errors="replace")
            if ctype == "text/plain":
                plain_parts.append(text)
            elif ctype == "text/html":
                html_parts.append(email_oauth.strip_html(text))
    else:
        payload = msg.get_payload(decode=True)
        if isinstance(payload, bytes):
            charset = msg.get_content_charset() or "utf-8"
            text = payload.decode(charset, errors="replace")
            if (msg.get_content_type() or "").lower() == "text/html":
                html_parts.append(email_oauth.strip_html(text))
            else:
                plain_parts.append(text)
        elif isinstance(msg.get_payload(), str):
            plain_parts.append(msg.get_payload())
    combined = "\n".join(plain_parts or html_parts).strip()
    return combined[:6000]


def _serialize_email_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "email": str(row["email"]),
        "provider": str(row["provider"] or "imap"),
        "imap_host": str(row["imap_host"] or ""),
        "imap_port": int(row["imap_port"] or 993),
        "imap_use_ssl": bool(int(row["imap_use_ssl"] if row["imap_use_ssl"] is not None else 1)),
        "email_profile_id": row["email_profile_id"] or "",
        "status": str(row["status"] or "available"),
        "bound_profile_id": str(row["bound_profile_id"] or ""),
        "bound_platform": str(row["bound_platform"] or ""),
        "has_password": bool(row["password_enc"]),
        "has_oauth": bool(row["oauth_enc"]),
        "notes": str(row["notes"] or ""),
        "created_at": str(row["created_at"] or ""),
    }


def _parse_email_line(raw_line: str, default_provider: str, default_host: str, default_port: int, default_ssl: bool) -> dict[str, Any] | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    if "|" in line:
        parts = [p.strip() for p in line.split("|")]
    elif "----" in line:
        parts = [p.strip() for p in line.split("----")]
    elif "," in line:
        parts = [p.strip() for p in line.split(",")]
    else:
        parts = [line]

    addr = parts[0]
    if "@" not in addr:
        return None

    # Support Microsoft OAuth pipe export format (`email|pw|refresh_token|client_id` etc.)
    if len(parts) >= 3 and (email_oauth.looks_like_ms_refresh_token(parts[2]) or (len(parts) >= 4 and email_oauth.looks_like_uuid(parts[3]))):
        parsed = email_oauth.parse_pipe_oauth_line(line)
        return {
            "email": parsed.get("email") or addr,
            "password": parsed.get("email_password") or (parts[1] if len(parts) > 1 else ""),
            "provider": "microsoft_graph",
            "oauth_client_id": parsed.get("client_id") or "",
            "oauth_refresh_token": parsed.get("refresh_token") or "",
            "oauth_tenant": parsed.get("tenant") or email_oauth.default_tenant_for_email(addr),
            "imap_host": "",
            "imap_port": 993,
            "imap_use_ssl": True,
        }

    password = parts[1] if len(parts) > 1 else ""
    host = parts[2] if len(parts) > 2 and parts[2] else default_host
    port = default_port
    if len(parts) > 3 and parts[3].isdigit():
        port = int(parts[3])
    return {
        "email": addr,
        "password": password,
        "provider": default_provider,
        "imap_host": host,
        "imap_port": port,
        "imap_use_ssl": default_ssl,
    }


def import_emails(
    *,
    items: list[dict[str, Any]] | None = None,
    lines: str | None = None,
    default_provider: str = "imap",
    default_imap_host: str = "",
    default_imap_port: int = 993,
    default_imap_use_ssl: bool = True,
) -> dict[str, Any]:
    parsed_items: list[dict[str, Any]] = []
    if items:
        parsed_items.extend(dict(it) for it in items if isinstance(it, dict))
    if lines:
        for ln in str(lines).splitlines():
            parsed = _parse_email_line(ln, default_provider, default_imap_host, default_imap_port, default_imap_use_ssl)
            if parsed:
                parsed_items.append(parsed)

    now = db.now()
    imported = 0
    updated = 0
    skipped = 0
    results: list[dict[str, Any]] = []

    with db.session() as conn:
        _ensure_immediate(conn)
        for item in parsed_items:
            addr = str(item.get("email") or "").strip().lower()
            if not addr or "@" not in addr or len(addr) > 254:
                skipped += 1
                continue
            provider = str(item.get("provider") or default_provider or "imap").strip().lower()
            if provider not in VALID_EMAIL_PROVIDERS:
                provider = "imap"
            domain = addr.partition("@")[2]
            fallback_host, fallback_port = _IMAP_HOST_DEFAULTS.get(domain, ("", 993))
            imap_host = str(item.get("imap_host") or default_imap_host or fallback_host).strip()
            try:
                imap_port = int(item.get("imap_port") or default_imap_port or fallback_port)
            except (TypeError, ValueError):
                imap_port = 993
            imap_port = max(1, min(imap_port, 65535))
            imap_use_ssl = 1 if bool(item.get("imap_use_ssl", default_imap_use_ssl)) else 0

            pw_plain = str(item.get("password") or "")
            pw_enc = secret_store.encrypt(pw_plain) if pw_plain else ""

            oauth_enc = ""
            rtok = str(item.get("oauth_refresh_token") or item.get("refresh_token") or "").strip()
            cid = str(item.get("oauth_client_id") or item.get("client_id") or "").strip()
            tenant = str(item.get("oauth_tenant") or item.get("tenant") or "").strip()
            if rtok or cid:
                oauth_blob = json.dumps(
                    {
                        "provider": "microsoft_graph",
                        "email": addr,
                        "client_id": cid,
                        "refresh_token": rtok,
                        "tenant": tenant or email_oauth.default_tenant_for_email(addr),
                    },
                    ensure_ascii=False,
                )
                oauth_enc = secret_store.encrypt(oauth_blob)
                if provider == "imap":
                    provider = "microsoft_graph"

            ep_id = str(item.get("email_profile_id") or "").strip() or None
            if ep_id is not None:
                exists_prof = conn.execute("SELECT 1 FROM profiles WHERE id=?", (ep_id,)).fetchone()
                if exists_prof is None:
                    ep_id = None
            notes = str(item.get("notes") or "").strip()[:500]

            existing = conn.execute("SELECT * FROM reg_emails WHERE email=?", (addr,)).fetchone()
            if existing is None:
                eid = f"rem_{secrets.token_hex(6)}"
                conn.execute(
                    """
                    INSERT INTO reg_emails(
                      id, email, password_enc, provider, imap_host, imap_port, imap_use_ssl,
                      oauth_enc, email_profile_id, status, notes, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'available', ?, ?, ?)
                    """,
                    (
                        eid, addr, pw_enc, provider, imap_host, imap_port, imap_use_ssl,
                        oauth_enc, ep_id, notes, now, now,
                    ),
                )
                imported += 1
            else:
                eid = str(existing["id"])
                conn.execute(
                    """
                    UPDATE reg_emails
                       SET password_enc = CASE WHEN ? != '' THEN ? ELSE password_enc END,
                           provider = ?,
                           imap_host = CASE WHEN ? != '' THEN ? ELSE imap_host END,
                           imap_port = ?,
                           imap_use_ssl = ?,
                           oauth_enc = CASE WHEN ? != '' THEN ? ELSE oauth_enc END,
                           email_profile_id = COALESCE(?, email_profile_id),
                           notes = CASE WHEN ? != '' THEN ? ELSE notes END,
                           updated_at = ?
                     WHERE id = ?
                    """,
                    (
                        pw_enc, pw_enc, provider, imap_host, imap_host, imap_port, imap_use_ssl,
                        oauth_enc, oauth_enc, ep_id, notes, notes, now, eid,
                    ),
                )
                updated += 1

            row = conn.execute("SELECT * FROM reg_emails WHERE id=?", (eid,)).fetchone()
            if row is not None:
                results.append(_serialize_email_row(row))

    return {"imported": imported, "updated": updated, "skipped": skipped, "items": results}


def list_emails(*, status: str = "", limit: int = 200) -> list[dict[str, Any]]:
    eff_limit = max(1, min(int(limit or 200), 1000))
    clauses = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status.strip().lower())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.session() as conn:
        rows = conn.execute(
            f"SELECT * FROM reg_emails {where_sql} ORDER BY created_at DESC LIMIT ?",
            (*params, eff_limit),
        ).fetchall()
    return [_serialize_email_row(r) for r in rows]


def delete_email(email_id: str) -> bool:
    with db.session() as conn:
        _ensure_immediate(conn)
        row = conn.execute("SELECT status FROM reg_emails WHERE id=?", (email_id,)).fetchone()
        if row is None:
            return False
        if row["status"] == "leased":
            raise ValueError("该邮箱正在被注册任务租用，暂不可删除")
        conn.execute("DELETE FROM reg_emails WHERE id=?", (email_id,))
        return True


def acquire_email(
    *,
    email_id: str = "",
    profile_id: str = "",
    platform: str = "",
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any] | None:
    def _impl(c: sqlite3.Connection) -> dict[str, Any] | None:
        _ensure_immediate(c)
        if email_id:
            row = c.execute(
                "SELECT * FROM reg_emails WHERE id=? AND status='available'",
                (email_id,),
            ).fetchone()
        else:
            row = c.execute(
                "SELECT * FROM reg_emails WHERE status='available' ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        now = db.now()
        cur = c.execute(
            "UPDATE reg_emails SET status='leased', bound_profile_id=?, bound_platform=?, updated_at=? "
            "WHERE id=? AND status='available'",
            (profile_id, platform, now, row["id"]),
        )
        if cur.rowcount != 1:
            return None
        updated = c.execute("SELECT * FROM reg_emails WHERE id=?", (row["id"],)).fetchone()
        return _serialize_email_row(updated) if updated else None

    if conn is not None:
        return _impl(conn)
    with db.session() as own:
        return _impl(own)


def release_email(email_id: str, *, conn: sqlite3.Connection | None = None) -> bool:
    def _impl(c: sqlite3.Connection) -> bool:
        _ensure_immediate(c)
        cur = c.execute(
            "UPDATE reg_emails SET status='available', bound_profile_id='', bound_platform=?, updated_at=? "
            "WHERE id=? AND status='leased'",
            ("", db.now(), email_id),
        )
        return cur.rowcount == 1

    if conn is not None:
        return _impl(conn)
    with db.session() as own:
        return _impl(own)


def consume_email(
    email_id: str,
    *,
    profile_id: str = "",
    platform: str = "",
    conn: sqlite3.Connection | None = None,
) -> bool:
    def _impl(c: sqlite3.Connection) -> bool:
        _ensure_immediate(c)
        cur = c.execute(
            "UPDATE reg_emails SET status='consumed', bound_profile_id=?, bound_platform=?, updated_at=? "
            "WHERE id=? AND status IN ('available','leased')",
            (profile_id, platform, db.now(), email_id),
        )
        return cur.rowcount == 1

    if conn is not None:
        return _impl(conn)
    with db.session() as own:
        return _impl(own)


def _fetch_imap_mail_items(
    *,
    address: str,
    password: str,
    host: str,
    port: int,
    use_ssl: bool,
    limit: int = 10,
) -> list[dict[str, Any]]:
    if not host or not password:
        raise ValueError("IMAP 邮箱缺少服务器地址或密码")
    client: imaplib.IMAP4
    if use_ssl:
        client = imaplib.IMAP4_SSL(host, port, timeout=15)
    else:
        client = imaplib.IMAP4(host, port, timeout=15)
    try:
        client.login(address, password)
        status, _ = client.select("INBOX", readonly=True)
        if status != "OK":
            return []
        st_search, data = client.search(None, "ALL")
        if st_search != "OK" or not data or not data[0]:
            return []
        msg_ids = data[0].split()
        recent_ids = list(reversed(msg_ids[-limit:]))
        items: list[dict[str, Any]] = []
        for mid in recent_ids:
            st_fetch, msg_data = client.fetch(mid, "(RFC822)")
            if st_fetch != "OK" or not msg_data:
                continue
            raw_bytes = b""
            for part in msg_data:
                if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                    raw_bytes = bytes(part[1])
                    break
            if not raw_bytes:
                continue
            msg = std_email.message_from_bytes(raw_bytes)
            subj = _decode_mime_header(msg.get("Subject"))
            sender = _decode_mime_header(msg.get("From"))
            date_hdr = _decode_mime_header(msg.get("Date"))
            recv_ts = 0.0
            if date_hdr:
                try:
                    dt = parsedate_to_datetime(date_hdr)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    recv_ts = dt.timestamp()
                except (TypeError, ValueError):
                    recv_ts = 0.0
            body = _extract_email_body(msg)
            items.append(
                {
                    "subject": subj[:300],
                    "snippet": body[:600],
                    "body": body,
                    "sender": sender[:120],
                    "received_at": date_hdr[:64],
                    "received_ts": recv_ts,
                    "unread": True,
                }
            )
        return items
    finally:
        try:
            client.logout()
        except Exception:
            pass


def fetch_email_otp(
    email_id: str,
    *,
    domain_hints: tuple[str, ...] = (),
    expected_len: int = 6,
    cutoff_ts: float = 0.0,
    timeout_sec: float = 30.0,
    poll_interval: float = 1.5,
) -> dict[str, Any]:
    """Poll the bound mailbox (IMAP / Microsoft Graph / Webmail Profile) for an OTP code."""
    with db.session() as conn:
        row = conn.execute("SELECT * FROM reg_emails WHERE id=?", (email_id,)).fetchone()
        if row is None:
            raise KeyError("邮箱资源不存在")
        row_dict = dict(row)

    provider = str(row_dict.get("provider") or "imap")
    deadline = time.monotonic() + max(0.5, float(timeout_sec))
    last_err = ""

    while True:
        items: list[dict[str, Any]] = []
        try:
            if provider == "imap":
                pw = secret_store.decrypt(row_dict.get("password_enc")) or ""
                items = _fetch_imap_mail_items(
                    address=str(row_dict["email"]),
                    password=pw,
                    host=str(row_dict.get("imap_host") or ""),
                    port=int(row_dict.get("imap_port") or 993),
                    use_ssl=bool(int(row_dict.get("imap_use_ssl") if row_dict.get("imap_use_ssl") is not None else 1)),
                )
            elif provider == "microsoft_graph":
                raw_oauth = secret_store.decrypt(row_dict.get("oauth_enc")) or "{}"
                cfg = json.loads(raw_oauth)
                tok_res = email_oauth.exchange_refresh_token(
                    cfg,
                    proxy_url=email_oauth.resolve_profile_proxy_url(row_dict.get("email_profile_id") or "")
                    if row_dict.get("email_profile_id")
                    else None,
                )
                items = email_oauth.fetch_recent_messages(tok_res["access_token"], top=15)
            elif provider == "webmail_profile":
                ep_id = str(row_dict.get("email_profile_id") or "").strip()
                if not ep_id:
                    raise ValueError("webmail_profile 邮箱未绑定 email_profile_id")
                with db.session() as conn:
                    ep_row = conn.execute("SELECT * FROM profiles WHERE id=?", (ep_id,)).fetchone()
                if ep_row is None:
                    raise ValueError("绑定的 Webmail 浏览器环境不存在")
                res = email_otp._read_otp_once_from_running_email_dir(
                    ep_row["user_data_dir"],
                    ep_row,
                    domain_hints=domain_hints,
                    expected_len=expected_len,
                    cutoff_ts=cutoff_ts if cutoff_ts > 0 else time.time() - 600,
                )
                if res and res.get("code"):
                    return {"ok": True, "provider": provider, **res}

            if cutoff_ts > 0 and items:
                filtered = [
                    it for it in items
                    if not it.get("received_ts") or float(it.get("received_ts") or 0.0) >= cutoff_ts
                ]
                items = filtered

            if items:
                hit = email_otp.extract_otp_from_mail_items(
                    items,
                    domain_hints=domain_hints,
                    expected_len=expected_len,
                )
                if hit and hit.get("code"):
                    return {"ok": True, "provider": provider, **hit}
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)

        if time.monotonic() >= deadline:
            break
        time.sleep(min(poll_interval, max(0.05, deadline - time.monotonic())))

    raise TimeoutError(f"等待邮箱验证码超时（provider={provider}{': ' + last_err if last_err else ''}）")


# ---------------------------------------------------------------------------
# Extensible SMS OTP Providers & reg_phones pool
# ---------------------------------------------------------------------------


@runtime_checkable
class SmsOtpProvider(Protocol):
    """Protocol for pluggable enterprise/BYO SMS OTP providers."""

    def fetch_otp(
        self,
        phone: str,
        *,
        provider_ref: str = "",
        domain_hints: tuple[str, ...] = (),
        expected_len: int = 6,
        max_age_sec: int = 900,
    ) -> dict[str, Any] | None: ...


class BaseSmsOtpProvider(ABC):
    @abstractmethod
    def fetch_otp(
        self,
        phone: str,
        *,
        provider_ref: str = "",
        domain_hints: tuple[str, ...] = (),
        expected_len: int = 6,
        max_age_sec: int = 900,
    ) -> dict[str, Any] | None:
        raise NotImplementedError


class WebhookSmsProvider(BaseSmsOtpProvider):
    """Reads messages delivered to Moltskin's local `/api/v1/sms-inbox/webhook`."""

    def fetch_otp(
        self,
        phone: str,
        *,
        provider_ref: str = "",
        domain_hints: tuple[str, ...] = (),
        expected_len: int = 6,
        max_age_sec: int = 900,
    ) -> dict[str, Any] | None:
        return sms_otp.find_best_sms_otp(
            phone,
            domain_hints=domain_hints,
            expected_len=expected_len,
            max_age_sec=max_age_sec,
        )


class ModemPoolHttpProvider(BaseSmsOtpProvider):
    """Pulls SMS OTPs from an operator-owned modem gateway HTTP API (`provider_ref` or `sms_otp` config)."""

    def fetch_otp(
        self,
        phone: str,
        *,
        provider_ref: str = "",
        domain_hints: tuple[str, ...] = (),
        expected_len: int = 6,
        max_age_sec: int = 900,
    ) -> dict[str, Any] | None:
        ref_url = str(provider_ref or "").strip()
        if ref_url.startswith(("http://", "https://")):
            sep = "&" if "?" in ref_url else "?"
            target_url = f"{ref_url}{sep}phone={urllib.request.quote(phone)}"
            req = urllib.request.Request(target_url, headers={"Accept": "application/json"}, method="GET")
            with urllib.request.urlopen(req, timeout=6.0) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
            raw_items: list[dict[str, Any]] = []
            if isinstance(data, list):
                raw_items = [x for x in data if isinstance(x, dict)]
            elif isinstance(data, dict):
                for key in ("messages", "items", "data", "records"):
                    if isinstance(data.get(key), list):
                        raw_items = [x for x in data[key] if isinstance(x, dict)]
                        break
                if not raw_items and (data.get("body") or data.get("text") or data.get("code")):
                    raw_items = [data]
            for item in raw_items:
                body_text = str(item.get("body") or item.get("text") or item.get("message") or "").strip()
                code = str(item.get("code") or "").strip()
                if code and not body_text:
                    body_text = f"Verification code: {code}"
                if body_text:
                    sms_otp.record_sms_message(
                        phone=str(item.get("phone") or phone),
                        sender=str(item.get("sender") or item.get("from") or ""),
                        body=body_text,
                        source="custom_api",
                    )
        else:
            try:
                sms_otp.pull_external_sms(phone, timeout_sec=6.0)
            except Exception:
                pass
        return sms_otp.find_best_sms_otp(
            phone,
            domain_hints=domain_hints,
            expected_len=expected_len,
            max_age_sec=max_age_sec,
        )


class TwilioSmsProvider(BaseSmsOtpProvider):
    """Pulls SMS OTPs via configured Twilio enterprise credentials in `sms_otp`."""

    def fetch_otp(
        self,
        phone: str,
        *,
        provider_ref: str = "",
        domain_hints: tuple[str, ...] = (),
        expected_len: int = 6,
        max_age_sec: int = 900,
    ) -> dict[str, Any] | None:
        try:
            sms_otp.pull_external_sms(phone, timeout_sec=6.0)
        except Exception:
            pass
        return sms_otp.find_best_sms_otp(
            phone,
            domain_hints=domain_hints,
            expected_len=expected_len,
            max_age_sec=max_age_sec,
        )


_SMS_PROVIDERS: dict[str, SmsOtpProvider] = {
    "webhook": WebhookSmsProvider(),
    "custom_api": ModemPoolHttpProvider(),
    "twilio": TwilioSmsProvider(),
}


def register_sms_provider(name: str, provider: SmsOtpProvider) -> None:
    key = str(name or "").strip().lower()
    if not key:
        raise ValueError("SMS provider name 不能为空")
    _SMS_PROVIDERS[key] = provider


def get_sms_provider(name: str) -> SmsOtpProvider:
    key = str(name or "webhook").strip().lower()
    return _SMS_PROVIDERS.get(key) or _SMS_PROVIDERS["webhook"]


def _serialize_phone_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "phone": str(row["phone"]),
        "country_code": str(row["country_code"] or ""),
        "provider_type": str(row["provider_type"] or "webhook"),
        "provider_ref": str(row["provider_ref"] or ""),
        "status": str(row["status"] or "available"),
        "bound_profile_id": str(row["bound_profile_id"] or ""),
        "bound_platform": str(row["bound_platform"] or ""),
        "created_at": str(row["created_at"] or ""),
    }


def import_phones(
    *,
    items: list[dict[str, Any]] | None = None,
    lines: str | None = None,
    default_country_code: str = "",
    default_provider_type: str = "webhook",
    default_provider_ref: str = "",
) -> dict[str, Any]:
    parsed: list[dict[str, Any]] = []
    if items:
        parsed.extend(dict(it) for it in items if isinstance(it, dict))
    if lines:
        for ln in str(lines).splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            parts = [p.strip() for p in re.split(r"[|,]", s)]
            parsed.append(
                {
                    "phone": parts[0],
                    "country_code": parts[1] if len(parts) > 1 and parts[1] else default_country_code,
                    "provider_type": parts[2] if len(parts) > 2 and parts[2] else default_provider_type,
                    "provider_ref": parts[3] if len(parts) > 3 and parts[3] else default_provider_ref,
                }
            )

    now = db.now()
    imported = 0
    updated = 0
    skipped = 0
    results: list[dict[str, Any]] = []

    with db.session() as conn:
        _ensure_immediate(conn)
        for item in parsed:
            raw_phone = str(item.get("phone") or "").strip()
            norm = sms_otp.normalize_phone_digits(raw_phone)
            if len(norm) < 7 or len(norm) > 20:
                skipped += 1
                continue
            cc = str(item.get("country_code") or default_country_code or "").strip().upper()[:8]
            ptype = str(item.get("provider_type") or default_provider_type or "webhook").strip().lower()
            if ptype not in VALID_PHONE_PROVIDERS and ptype not in _SMS_PROVIDERS:
                ptype = "webhook"
            pref = str(item.get("provider_ref") or default_provider_ref or "").strip()[:512]

            existing = conn.execute("SELECT * FROM reg_phones WHERE phone=?", (raw_phone,)).fetchone()
            if existing is None:
                pid = f"rph_{secrets.token_hex(6)}"
                conn.execute(
                    """
                    INSERT INTO reg_phones(
                      id, phone, phone_norm, country_code, provider_type, provider_ref,
                      status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'available', ?, ?)
                    """,
                    (pid, raw_phone, norm, cc, ptype, pref, now, now),
                )
                imported += 1
            else:
                pid = str(existing["id"])
                conn.execute(
                    """
                    UPDATE reg_phones
                       SET phone_norm = ?,
                           country_code = CASE WHEN ? != '' THEN ? ELSE country_code END,
                           provider_type = ?,
                           provider_ref = CASE WHEN ? != '' THEN ? ELSE provider_ref END,
                           updated_at = ?
                     WHERE id = ?
                    """,
                    (norm, cc, cc, ptype, pref, pref, now, pid),
                )
                updated += 1
            row = conn.execute("SELECT * FROM reg_phones WHERE id=?", (pid,)).fetchone()
            if row is not None:
                results.append(_serialize_phone_row(row))

    return {"imported": imported, "updated": updated, "skipped": skipped, "items": results}


def list_phones(*, status: str = "", country_code: str = "", limit: int = 200) -> list[dict[str, Any]]:
    eff_limit = max(1, min(int(limit or 200), 1000))
    clauses = []
    params: list[Any] = []
    if status:
        clauses.append("status = ?")
        params.append(status.strip().lower())
    if country_code:
        clauses.append("upper(country_code) = ?")
        params.append(country_code.strip().upper())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.session() as conn:
        rows = conn.execute(
            f"SELECT * FROM reg_phones {where_sql} ORDER BY created_at DESC LIMIT ?",
            (*params, eff_limit),
        ).fetchall()
    return [_serialize_phone_row(r) for r in rows]


def delete_phone(phone_id: str) -> bool:
    with db.session() as conn:
        _ensure_immediate(conn)
        row = conn.execute("SELECT status FROM reg_phones WHERE id=?", (phone_id,)).fetchone()
        if row is None:
            return False
        if row["status"] == "leased":
            raise ValueError("该号码正在被注册任务租用，暂不可删除")
        conn.execute("DELETE FROM reg_phones WHERE id=?", (phone_id,))
        return True


def acquire_phone(
    *,
    phone_id: str = "",
    country_code: str = "",
    profile_id: str = "",
    platform: str = "",
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any] | None:
    def _impl(c: sqlite3.Connection) -> dict[str, Any] | None:
        _ensure_immediate(c)
        if phone_id:
            row = c.execute(
                "SELECT * FROM reg_phones WHERE id=? AND status='available'",
                (phone_id,),
            ).fetchone()
        elif country_code:
            row = c.execute(
                "SELECT * FROM reg_phones WHERE status='available' AND upper(country_code)=? "
                "ORDER BY created_at ASC LIMIT 1",
                (country_code.strip().upper(),),
            ).fetchone()
            if row is None:
                row = c.execute(
                    "SELECT * FROM reg_phones WHERE status='available' ORDER BY created_at ASC LIMIT 1"
                ).fetchone()
        else:
            row = c.execute(
                "SELECT * FROM reg_phones WHERE status='available' ORDER BY created_at ASC LIMIT 1"
            ).fetchone()
        if row is None:
            return None
        cur = c.execute(
            "UPDATE reg_phones SET status='leased', bound_profile_id=?, bound_platform=?, updated_at=? "
            "WHERE id=? AND status='available'",
            (profile_id, platform, db.now(), row["id"]),
        )
        if cur.rowcount != 1:
            return None
        updated = c.execute("SELECT * FROM reg_phones WHERE id=?", (row["id"],)).fetchone()
        return _serialize_phone_row(updated) if updated else None

    if conn is not None:
        return _impl(conn)
    with db.session() as own:
        return _impl(own)


def release_phone(phone_id: str, *, cooldown_sec: int = 0, conn: sqlite3.Connection | None = None) -> bool:
    def _impl(c: sqlite3.Connection) -> bool:
        _ensure_immediate(c)
        if cooldown_sec > 0:
            cd_until = datetime.fromtimestamp(time.time() + cooldown_sec, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            cur = c.execute(
                "UPDATE reg_phones SET status='cooldown', cooldown_until=?, bound_profile_id='', "
                "bound_platform='', updated_at=? WHERE id=? AND status='leased'",
                (cd_until, db.now(), phone_id),
            )
        else:
            cur = c.execute(
                "UPDATE reg_phones SET status='available', cooldown_until=NULL, bound_profile_id='', "
                "bound_platform='', updated_at=? WHERE id=? AND status='leased'",
                (db.now(), phone_id),
            )
        return cur.rowcount == 1

    if conn is not None:
        return _impl(conn)
    with db.session() as own:
        return _impl(own)


def consume_phone(
    phone_id: str,
    *,
    profile_id: str = "",
    platform: str = "",
    conn: sqlite3.Connection | None = None,
) -> bool:
    def _impl(c: sqlite3.Connection) -> bool:
        _ensure_immediate(c)
        cur = c.execute(
            "UPDATE reg_phones SET status='consumed', bound_profile_id=?, bound_platform=?, updated_at=? "
            "WHERE id=? AND status IN ('available','leased')",
            (profile_id, platform, db.now(), phone_id),
        )
        return cur.rowcount == 1

    if conn is not None:
        return _impl(conn)
    with db.session() as own:
        return _impl(own)


def fetch_sms_otp(
    phone_id: str,
    *,
    domain_hints: tuple[str, ...] = (),
    expected_len: int = 6,
    timeout_sec: float = 30.0,
    poll_interval: float = 1.5,
) -> dict[str, Any]:
    """Poll the configured pluggable SMS OTP provider for `phone_id`."""
    with db.session() as conn:
        row = conn.execute("SELECT * FROM reg_phones WHERE id=?", (phone_id,)).fetchone()
        if row is None:
            raise KeyError("接码号码资源不存在")
        row_dict = dict(row)

    ptype = str(row_dict.get("provider_type") or "webhook").strip().lower()
    pref = str(row_dict.get("provider_ref") or "").strip()
    phone = str(row_dict["phone"])
    provider = get_sms_provider(ptype)

    deadline = time.monotonic() + max(0.5, float(timeout_sec))
    last_err = ""
    while True:
        try:
            hit = provider.fetch_otp(
                phone,
                provider_ref=pref,
                domain_hints=domain_hints,
                expected_len=expected_len,
                max_age_sec=900,
            )
            if hit and hit.get("code"):
                return {"ok": True, "provider_type": ptype, **hit}
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)

        if time.monotonic() >= deadline:
            break
        time.sleep(min(poll_interval, max(0.05, deadline - time.monotonic())))

    raise TimeoutError(f"等待短信验证码超时（provider={ptype}{': ' + last_err if last_err else ''}）")


# ---------------------------------------------------------------------------
# Offline Geo-Consistent Personas
# ---------------------------------------------------------------------------


def _serialize_persona_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    try:
        extra = json.loads(row["extra_json"] or "{}")
    except (TypeError, ValueError):
        extra = {}
    return {
        "id": str(row["id"]),
        "country_code": str(row["country_code"]),
        "locale": str(row["locale"]),
        "timezone": str(row["timezone"]),
        "first_name": str(row["first_name"]),
        "last_name": str(row["last_name"]),
        "full_name": str(row["full_name"]),
        "username_hint": str(row["username_hint"] or ""),
        "birth_date": str(row["birth_date"] or ""),
        "gender": str(row["gender"] or ""),
        "extra": extra if isinstance(extra, dict) else {},
        "created_at": str(row["created_at"] or ""),
    }


def generate_persona(
    country_code: str = "US",
    locale: str | None = None,
    timezone: str | None = None,
    *,
    persist: bool = True,
) -> dict[str, Any]:
    cc = str(country_code or "US").strip().upper() or "US"
    default_loc, default_tz = _COUNTRY_LOCALE_DEFAULTS.get(cc, ("en-US", "America/New_York"))
    if not locale or not timezone:
        try:
            g_lang, g_tz = geoip.resolve_country_locale(cc)
            if not locale and g_lang:
                locale = g_lang
            if not timezone and g_tz:
                timezone = g_tz
        except Exception:
            pass
    eff_locale = str(locale or default_loc)
    eff_tz = str(timezone or default_tz)

    firsts, lasts = _PERSONA_NAMES.get(cc, _PERSONA_NAMES["US"])
    first = firsts[secrets.randbelow(len(firsts))]
    last = lasts[secrets.randbelow(len(lasts))]
    full_name = f"{first} {last}"
    suffix = secrets.randbelow(9000) + 1000
    username_hint = re.sub(r"[^a-z0-9]", "", f"{first}{last}".lower())[:14] + str(suffix)
    year = 1982 + secrets.randbelow(23)  # 1982..2004 (22..44 yrs)
    month = 1 + secrets.randbelow(12)
    day = 1 + secrets.randbelow(28)
    birth_date = f"{year:04d}-{month:02d}-{day:02d}"
    gender = ("female", "male")[secrets.randbelow(2)]
    pid = f"rper_{secrets.token_hex(6)}"
    now = db.now()
    extra = {"country_code": cc, "locale": eff_locale, "timezone": eff_tz}

    if persist:
        with db.session() as conn:
            conn.execute(
                """
                INSERT INTO reg_personas(
                  id, country_code, locale, timezone, first_name, last_name, full_name,
                  username_hint, birth_date, gender, extra_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid, cc, eff_locale, eff_tz, first, last, full_name,
                    username_hint, birth_date, gender, json.dumps(extra, ensure_ascii=False), now,
                ),
            )

    return {
        "id": pid,
        "country_code": cc,
        "locale": eff_locale,
        "timezone": eff_tz,
        "first_name": first,
        "last_name": last,
        "full_name": full_name,
        "username_hint": username_hint,
        "birth_date": birth_date,
        "gender": gender,
        "extra": extra,
        "password_suggestion": vault.generate_password(18),
        "created_at": now,
    }


def generate_personas_batch(
    country_code: str = "US",
    count: int = 1,
    locale: str | None = None,
    timezone: str | None = None,
) -> list[dict[str, Any]]:
    eff_count = max(1, min(int(count or 1), 100))
    return [generate_persona(country_code, locale=locale, timezone=timezone, persist=True) for _ in range(eff_count)]


def list_personas(*, country_code: str = "", limit: int = 200) -> list[dict[str, Any]]:
    eff_limit = max(1, min(int(limit or 200), 1000))
    clauses = []
    params: list[Any] = []
    if country_code:
        clauses.append("upper(country_code) = ?")
        params.append(country_code.strip().upper())
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.session() as conn:
        rows = conn.execute(
            f"SELECT * FROM reg_personas {where_sql} ORDER BY created_at DESC LIMIT ?",
            (*params, eff_limit),
        ).fetchall()
    return [_serialize_persona_row(r) for r in rows]

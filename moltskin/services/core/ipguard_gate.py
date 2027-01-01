"""Global 1-Exit-IP = 1-Account IP registry ledger and /24 pre-launch gate.

Enforces serialized ``BEGIN IMMEDIATE`` state transitions in ``moltskin.db``'s
``ip_registry_ledger`` table without touching Go's ``ipguard.db``:

- ``available`` -> ``leased`` -> ``available`` (pre-target failure, ``target_reached == 0``)
- ``leased`` (``target_reached == 1``) -> ``quarantined`` (risk failure or lease expiry)
- ``leased`` / ``available`` -> ``locked_permanent`` (account creation/binding succeeded;
  immutable across all profiles & platforms)
- ``/24`` subnet max concurrency & min launch interval derived directly from ``ip_registry_ledger``.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import ipaddress
import secrets
import sqlite3
from typing import Any

from . import db

VALID_LEDGER_STATUSES = frozenset({"available", "leased", "quarantined", "locked_permanent"})


class IPGateError(Exception):
    """Structured gate failure mapped cleanly to HTTP 409/422 or LaunchError."""

    def __init__(self, code: str, message: str, status: int = 409):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _fmt_ts(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(raw: str | None) -> datetime | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def normalize_ip(raw_ip: str | None) -> str:
    text = str(raw_ip or "").strip()
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""


def compute_subnet24(raw_ip: str | None) -> str:
    norm = normalize_ip(raw_ip)
    if not norm:
        return ""
    addr = ipaddress.ip_address(norm)
    if isinstance(addr, ipaddress.IPv4Address):
        octets = norm.split(".")
        return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"
    return str(ipaddress.ip_network(f"{norm}/64", strict=False))


def _ensure_immediate(conn: sqlite3.Connection) -> None:
    if not conn.in_transaction:
        conn.execute("BEGIN IMMEDIATE")


def _ledger_settings(conn: sqlite3.Connection) -> tuple[int, int, int]:
    settings = db.get_settings(
        {
            "ipguard_subnet24_max_concurrent": 1,
            "ipguard_subnet24_min_interval_sec": 60,
            "ipguard_quarantine_cooldown_sec": 86400,
        },
        conn=conn,
    )
    max_conc = max(0, int(settings["ipguard_subnet24_max_concurrent"]))
    min_interval = max(0, int(settings["ipguard_subnet24_min_interval_sec"]))
    cooldown_sec = max(1, int(settings["ipguard_quarantine_cooldown_sec"]))
    return max_conc, min_interval, cooldown_sec


def _row_to_dict(row: sqlite3.Row | dict[str, Any] | None) -> dict[str, Any] | None:
    if row is None:
        return None
    d = dict(row)
    d["asn"] = int(d.get("asn") or 0)
    d["target_reached"] = int(d.get("target_reached") or 0)
    return d


def _reap_expired_locked(conn: sqlite3.Connection, now_dt: datetime | None = None) -> int:
    """Reap expired leases and expired cooldowns inside an active ``BEGIN IMMEDIATE`` tx.

    Crucial invariant: an expired ``leased`` row with ``target_reached == 1`` NEVER
    returns to ``available`` — it transitions to ``quarantined`` with cooldown.
    """
    now = now_dt or _utc_now()
    now_iso = _fmt_ts(now) or db.now()
    _, _, default_cooldown_sec = _ledger_settings(conn)
    changed = 0

    leased_rows = conn.execute(
        "SELECT exit_ip, lease_expires_at, target_reached, quarantine_reason, attribution_code "
        "FROM ip_registry_ledger WHERE status = 'leased'"
    ).fetchall()
    for row in leased_rows:
        exp_dt = _parse_ts(row["lease_expires_at"])
        if exp_dt is None or exp_dt > now:
            continue
        if int(row["target_reached"] or 0) == 1:
            cooldown_until = _fmt_ts(now + timedelta(seconds=default_cooldown_sec))
            reason = str(row["quarantine_reason"] or "").strip() or "lease_expired_post_target"
            attr = str(row["attribution_code"] or "").strip() or "LEASE_EXPIRED_POST_TARGET"
            conn.execute(
                """
                UPDATE ip_registry_ledger
                   SET status = 'quarantined',
                       lease_token = '',
                       lease_profile_id = '',
                       lease_task_id = '',
                       lease_platform = '',
                       lease_expires_at = NULL,
                       cooldown_until = ?,
                       quarantine_reason = ?,
                       attribution_code = ?,
                       updated_at = ?
                 WHERE exit_ip = ? AND status = 'leased'
                """,
                (cooldown_until, reason, attr, now_iso, row["exit_ip"]),
            )
        else:
            conn.execute(
                """
                UPDATE ip_registry_ledger
                   SET status = 'available',
                       lease_token = '',
                       lease_profile_id = '',
                       lease_task_id = '',
                       lease_platform = '',
                       lease_expires_at = NULL,
                       target_reached = 0,
                       updated_at = ?
                 WHERE exit_ip = ? AND status = 'leased'
                """,
                (now_iso, row["exit_ip"]),
            )
        changed += 1

    quar_rows = conn.execute(
        "SELECT exit_ip, cooldown_until FROM ip_registry_ledger "
        "WHERE status = 'quarantined' AND cooldown_until IS NOT NULL AND cooldown_until != ''"
    ).fetchall()
    for row in quar_rows:
        cd_dt = _parse_ts(row["cooldown_until"])
        if cd_dt is not None and cd_dt <= now:
            conn.execute(
                """
                UPDATE ip_registry_ledger
                   SET status = 'available',
                       target_reached = 0,
                       cooldown_until = NULL,
                       quarantine_reason = '',
                       attribution_code = '',
                       updated_at = ?
                 WHERE exit_ip = ? AND status = 'quarantined'
                """,
                (now_iso, row["exit_ip"]),
            )
            changed += 1
    return changed


def _check_subnet24_limits_locked(
    conn: sqlite3.Connection,
    *,
    exit_ip: str,
    subnet24: str,
    profile_id: str,
    registration_mode: bool,
    now_dt: datetime,
    existing_row: sqlite3.Row | dict[str, Any] | None,
) -> None:
    if not subnet24:
        return
    max_conc, min_interval, _ = _ledger_settings(conn)

    # Normal non-registration relaunch of the owner profile on its permanently locked IP
    # is allowed by the account-binding policy without re-triggering subnet throttling on itself.
    is_same_locked_relaunch = bool(
        not registration_mode
        and existing_row is not None
        and existing_row["status"] == "locked_permanent"
        and str(existing_row["locked_profile_id"] or "") == profile_id
    )
    if is_same_locked_relaunch:
        return

    is_own_active_lease = bool(
        existing_row is not None
        and existing_row["status"] == "leased"
        and str(existing_row["lease_profile_id"] or "") == profile_id
    )

    if max_conc > 0 and not is_own_active_lease:
        active_other = int(
            conn.execute(
                "SELECT COUNT(*) AS n FROM ip_registry_ledger "
                "WHERE subnet24 = ? AND status = 'leased' AND exit_ip != ?",
                (subnet24, exit_ip),
            ).fetchone()["n"]
        )
        if active_other >= max_conc:
            raise IPGateError(
                "SUBNET24_CONCURRENCY_LIMIT",
                f"/24 子网 ({subnet24}) 并发租约已达上限（{max_conc}），已阻止同段碰撞启动",
                409,
            )

    if min_interval > 0:
        rows = conn.execute(
            "SELECT exit_ip, status, lease_profile_id, locked_profile_id, last_launch_at "
            "FROM ip_registry_ledger "
            "WHERE subnet24 = ? AND last_launch_at IS NOT NULL AND last_launch_at != ''",
            (subnet24,),
        ).fetchall()
        for r in rows:
            if r["exit_ip"] == exit_ip and is_own_active_lease:
                continue
            last_dt = _parse_ts(r["last_launch_at"])
            if last_dt is None:
                continue
            elapsed = (now_dt - last_dt).total_seconds()
            if elapsed < min_interval:
                wait_sec = max(1, int(min_interval - elapsed))
                raise IPGateError(
                    "SUBNET24_MIN_INTERVAL",
                    f"/24 子网 ({subnet24}) 冷却中（距上次同段启动不足 {min_interval}s，请等待 {wait_sec}s）",
                    409,
                )


def _acquire_lease_impl(
    conn: sqlite3.Connection,
    *,
    exit_ip: str,
    profile_id: str,
    task_id: str,
    platform: str,
    ttl_sec: int,
    supplier: str,
    asn: int,
    now_dt: datetime | None,
) -> dict[str, Any]:
    _ensure_immediate(conn)
    norm_ip = normalize_ip(exit_ip)
    if not norm_ip:
        raise IPGateError("IP_UNVERIFIED", "无法为无效或缺失的出口 IP 申请租约", 422)
    clean_pid = str(profile_id or "").strip()
    if not clean_pid:
        raise IPGateError("INVALID_PROFILE", "profile_id 不能为空", 422)

    now = now_dt or _utc_now()
    now_iso = _fmt_ts(now) or db.now()
    eff_ttl = max(1, int(ttl_sec or 600))
    exp_iso = _fmt_ts(now + timedelta(seconds=eff_ttl))
    subnet24 = compute_subnet24(norm_ip)

    _reap_expired_locked(conn, now)

    row = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    if row is not None:
        st = row["status"]
        if st == "locked_permanent":
            raise IPGateError(
                "IP_ALREADY_CONSUMED",
                f"出口 IP {norm_ip} 已永久绑定至环境 {row['locked_profile_id']}（平台：{row['locked_platform'] or '-'}），严禁二次注册或跨号复用",
                409,
            )
        if st == "quarantined":
            raise IPGateError(
                "IP_QUARANTINED",
                f"出口 IP {norm_ip} 处于隔离冷却期（原因：{row['quarantine_reason'] or '风控隔离'}，解封时间：{row['cooldown_until'] or '-'}）",
                409,
            )
        if st == "leased":
            if str(row["lease_profile_id"] or "") != clean_pid or (
                task_id and str(row["lease_task_id"] or "") not in ("", task_id)
            ):
                raise IPGateError(
                    "IP_LEASED_BY_OTHER",
                    f"出口 IP {norm_ip} 已被环境 {row['lease_profile_id']} 占用租约",
                    409,
                )

    _check_subnet24_limits_locked(
        conn,
        exit_ip=norm_ip,
        subnet24=subnet24,
        profile_id=clean_pid,
        registration_mode=True,
        now_dt=now,
        existing_row=row,
    )

    reuse_same_lease = bool(
        row is not None
        and row["status"] == "leased"
        and str(row["lease_profile_id"] or "") == clean_pid
        and str(row["lease_token"] or "")
    )
    lease_token = str(row["lease_token"]) if reuse_same_lease else f"ipl_{secrets.token_hex(12)}"
    target_reached = int(row["target_reached"] or 0) if reuse_same_lease else 0

    conn.execute(
        """
        INSERT INTO ip_registry_ledger (
          exit_ip, subnet24, asn, supplier, status,
          lease_token, lease_profile_id, lease_task_id, lease_platform, lease_expires_at,
          target_reached, locked_profile_id, locked_platform, locked_account_hint, locked_at,
          cooldown_until, quarantine_reason, attribution_code, last_launch_at, updated_at
        ) VALUES (?, ?, ?, ?, 'leased', ?, ?, ?, ?, ?, ?, '', '', '', NULL, NULL, '', '', ?, ?)
        ON CONFLICT(exit_ip) DO UPDATE SET
          subnet24 = excluded.subnet24,
          asn = CASE WHEN excluded.asn > 0 THEN excluded.asn ELSE ip_registry_ledger.asn END,
          supplier = CASE WHEN excluded.supplier != '' THEN excluded.supplier ELSE ip_registry_ledger.supplier END,
          status = 'leased',
          lease_token = excluded.lease_token,
          lease_profile_id = excluded.lease_profile_id,
          lease_task_id = excluded.lease_task_id,
          lease_platform = excluded.lease_platform,
          lease_expires_at = excluded.lease_expires_at,
          target_reached = excluded.target_reached,
          cooldown_until = NULL,
          quarantine_reason = '',
          attribution_code = '',
          last_launch_at = excluded.last_launch_at,
          updated_at = excluded.updated_at
        WHERE ip_registry_ledger.status != 'locked_permanent'
        """,
        (
            norm_ip,
            subnet24,
            int(asn or 0),
            str(supplier or ""),
            lease_token,
            clean_pid,
            str(task_id or ""),
            str(platform or ""),
            exp_iso,
            target_reached,
            now_iso,
            now_iso,
        ),
    )
    updated = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    return _row_to_dict(updated) or {}


def acquire_exit_ip_lease(
    exit_ip: str,
    profile_id: str,
    *,
    task_id: str = "",
    platform: str = "",
    ttl_sec: int = 600,
    supplier: str = "",
    asn: int = 0,
    now_dt: datetime | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Atomically reserve an IP lease under ``BEGIN IMMEDIATE`` and /24 throttling."""
    if conn is not None:
        return _acquire_lease_impl(
            conn,
            exit_ip=exit_ip,
            profile_id=profile_id,
            task_id=task_id,
            platform=platform,
            ttl_sec=ttl_sec,
            supplier=supplier,
            asn=asn,
            now_dt=now_dt,
        )
    with db.session() as own_conn:
        return _acquire_lease_impl(
            own_conn,
            exit_ip=exit_ip,
            profile_id=profile_id,
            task_id=task_id,
            platform=platform,
            ttl_sec=ttl_sec,
            supplier=supplier,
            asn=asn,
            now_dt=now_dt,
        )


def _mark_target_reached_impl(
    conn: sqlite3.Connection,
    *,
    exit_ip: str,
    lease_token: str,
    profile_id: str,
    now_dt: datetime | None,
) -> dict[str, Any]:
    _ensure_immediate(conn)
    norm_ip = normalize_ip(exit_ip)
    if not norm_ip:
        raise IPGateError("IP_UNVERIFIED", "无效的出口 IP", 422)
    now = now_dt or _utc_now()
    now_iso = _fmt_ts(now) or db.now()
    _reap_expired_locked(conn, now)

    row = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    if row is None or row["status"] != "leased":
        raise IPGateError("IP_LEASE_NOT_ACTIVE", f"出口 IP {norm_ip} 当前没有有效租约", 409)
    if lease_token and str(row["lease_token"] or "") != lease_token:
        raise IPGateError("IP_LEASE_TOKEN_MISMATCH", "租约令牌不匹配", 409)
    if profile_id and str(row["lease_profile_id"] or "") != profile_id:
        raise IPGateError("IP_LEASED_BY_OTHER", "租约所属环境不匹配", 409)

    conn.execute(
        "UPDATE ip_registry_ledger SET target_reached = 1, updated_at = ? WHERE exit_ip = ?",
        (now_iso, norm_ip),
    )
    updated = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    return _row_to_dict(updated) or {}


def mark_exit_ip_target_reached(
    exit_ip: str,
    lease_token: str = "",
    *,
    profile_id: str = "",
    now_dt: datetime | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Mark a leased IP as having touched the target registration/checkout flow."""
    if conn is not None:
        return _mark_target_reached_impl(
            conn,
            exit_ip=exit_ip,
            lease_token=lease_token,
            profile_id=profile_id,
            now_dt=now_dt,
        )
    with db.session() as own_conn:
        return _mark_target_reached_impl(
            own_conn,
            exit_ip=exit_ip,
            lease_token=lease_token,
            profile_id=profile_id,
            now_dt=now_dt,
        )


def _release_pre_target_impl(
    conn: sqlite3.Connection,
    *,
    exit_ip: str,
    lease_token: str,
    profile_id: str,
    reason: str,
    attribution_code: str,
    cooldown_sec: int | None,
    now_dt: datetime | None,
) -> dict[str, Any]:
    _ensure_immediate(conn)
    norm_ip = normalize_ip(exit_ip)
    if not norm_ip:
        raise IPGateError("IP_UNVERIFIED", "无效的出口 IP", 422)
    now = now_dt or _utc_now()
    now_iso = _fmt_ts(now) or db.now()
    _, _, default_cd = _ledger_settings(conn)
    eff_cd = max(1, int(cooldown_sec)) if cooldown_sec is not None else default_cd
    _reap_expired_locked(conn, now)

    row = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    if row is None:
        raise IPGateError("IP_NOT_FOUND", f"台账中不存在出口 IP {norm_ip}", 404)
    st = row["status"]
    if st == "locked_permanent":
        raise IPGateError("IP_ALREADY_CONSUMED", f"出口 IP {norm_ip} 已永久绑定，不可释放", 409)
    if st == "quarantined":
        return _row_to_dict(row) or {}
    if st == "available":
        return _row_to_dict(row) or {}

    if lease_token and str(row["lease_token"] or "") != lease_token:
        raise IPGateError("IP_LEASE_TOKEN_MISMATCH", "租约令牌不匹配", 409)
    if profile_id and str(row["lease_profile_id"] or "") != profile_id:
        raise IPGateError("IP_LEASED_BY_OTHER", "租约所属环境不匹配", 409)

    if int(row["target_reached"] or 0) == 1:
        cd_until = _fmt_ts(now + timedelta(seconds=eff_cd))
        eff_reason = str(reason or "").strip() or "post_target_failure"
        eff_attr = str(attribution_code or "").strip() or "POST_TARGET_FAILURE"
        conn.execute(
            """
            UPDATE ip_registry_ledger
               SET status = 'quarantined',
                   lease_token = '',
                   lease_profile_id = '',
                   lease_task_id = '',
                   lease_platform = '',
                   lease_expires_at = NULL,
                   cooldown_until = ?,
                   quarantine_reason = ?,
                   attribution_code = ?,
                   updated_at = ?
             WHERE exit_ip = ? AND status = 'leased'
            """,
            (cd_until, eff_reason, eff_attr, now_iso, norm_ip),
        )
    else:
        conn.execute(
            """
            UPDATE ip_registry_ledger
               SET status = 'available',
                   lease_token = '',
                   lease_profile_id = '',
                   lease_task_id = '',
                   lease_platform = '',
                   lease_expires_at = NULL,
                   target_reached = 0,
                   cooldown_until = NULL,
                   quarantine_reason = '',
                   attribution_code = '',
                   updated_at = ?
             WHERE exit_ip = ? AND status = 'leased'
            """,
            (now_iso, norm_ip),
        )

    updated = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    return _row_to_dict(updated) or {}


def release_exit_ip_pre_target(
    exit_ip: str,
    lease_token: str = "",
    *,
    profile_id: str = "",
    reason: str = "",
    attribution_code: str = "",
    cooldown_sec: int | None = None,
    now_dt: datetime | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Release lease to ``available`` iff ``target_reached == 0``; otherwise ``quarantined``."""
    if conn is not None:
        return _release_pre_target_impl(
            conn,
            exit_ip=exit_ip,
            lease_token=lease_token,
            profile_id=profile_id,
            reason=reason,
            attribution_code=attribution_code,
            cooldown_sec=cooldown_sec,
            now_dt=now_dt,
        )
    with db.session() as own_conn:
        return _release_pre_target_impl(
            own_conn,
            exit_ip=exit_ip,
            lease_token=lease_token,
            profile_id=profile_id,
            reason=reason,
            attribution_code=attribution_code,
            cooldown_sec=cooldown_sec,
            now_dt=now_dt,
        )


def _quarantine_impl(
    conn: sqlite3.Connection,
    *,
    exit_ip: str,
    lease_token: str,
    profile_id: str,
    reason: str,
    attribution_code: str,
    cooldown_sec: int | None,
    now_dt: datetime | None,
) -> dict[str, Any]:
    _ensure_immediate(conn)
    norm_ip = normalize_ip(exit_ip)
    if not norm_ip:
        raise IPGateError("IP_UNVERIFIED", "无效的出口 IP", 422)
    now = now_dt or _utc_now()
    now_iso = _fmt_ts(now) or db.now()
    _, _, default_cd = _ledger_settings(conn)
    eff_cd = max(1, int(cooldown_sec)) if cooldown_sec is not None else default_cd
    cd_until = _fmt_ts(now + timedelta(seconds=eff_cd))
    subnet24 = compute_subnet24(norm_ip)
    _reap_expired_locked(conn, now)

    row = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    if row is not None and row["status"] == "locked_permanent":
        raise IPGateError("IP_ALREADY_CONSUMED", f"出口 IP {norm_ip} 已永久绑定，不可转为隔离", 409)
    if row is not None and row["status"] == "leased":
        if lease_token and str(row["lease_token"] or "") != lease_token:
            raise IPGateError("IP_LEASE_TOKEN_MISMATCH", "租约令牌不匹配", 409)
        if profile_id and str(row["lease_profile_id"] or "") != profile_id:
            raise IPGateError("IP_LEASED_BY_OTHER", "租约所属环境不匹配", 409)

    eff_reason = str(reason or "").strip() or "risk_control_failed"
    eff_attr = str(attribution_code or "").strip()
    conn.execute(
        """
        INSERT INTO ip_registry_ledger (
          exit_ip, subnet24, status, lease_token, lease_profile_id, lease_task_id, lease_platform,
          lease_expires_at, target_reached, locked_profile_id, locked_platform, locked_account_hint,
          locked_at, cooldown_until, quarantine_reason, attribution_code, updated_at
        ) VALUES (?, ?, 'quarantined', '', '', '', '', NULL, 1, '', '', '', NULL, ?, ?, ?, ?)
        ON CONFLICT(exit_ip) DO UPDATE SET
          status = 'quarantined',
          lease_token = '',
          lease_profile_id = '',
          lease_task_id = '',
          lease_platform = '',
          lease_expires_at = NULL,
          cooldown_until = excluded.cooldown_until,
          quarantine_reason = excluded.quarantine_reason,
          attribution_code = excluded.attribution_code,
          updated_at = excluded.updated_at
        WHERE ip_registry_ledger.status != 'locked_permanent'
        """,
        (norm_ip, subnet24, cd_until, eff_reason, eff_attr, now_iso),
    )
    updated = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    return _row_to_dict(updated) or {}


def quarantine_exit_ip(
    exit_ip: str,
    *,
    lease_token: str = "",
    profile_id: str = "",
    reason: str = "risk_control_failed",
    attribution_code: str = "",
    cooldown_sec: int | None = None,
    now_dt: datetime | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Quarantine an IP with cooldown (never available until cooldown expires or released)."""
    if conn is not None:
        return _quarantine_impl(
            conn,
            exit_ip=exit_ip,
            lease_token=lease_token,
            profile_id=profile_id,
            reason=reason,
            attribution_code=attribution_code,
            cooldown_sec=cooldown_sec,
            now_dt=now_dt,
        )
    with db.session() as own_conn:
        return _quarantine_impl(
            own_conn,
            exit_ip=exit_ip,
            lease_token=lease_token,
            profile_id=profile_id,
            reason=reason,
            attribution_code=attribution_code,
            cooldown_sec=cooldown_sec,
            now_dt=now_dt,
        )


def _lock_permanent_impl(
    conn: sqlite3.Connection,
    *,
    exit_ip: str,
    profile_id: str,
    platform: str,
    account_hint: str,
    lease_token: str,
    now_dt: datetime | None,
) -> dict[str, Any]:
    _ensure_immediate(conn)
    norm_ip = normalize_ip(exit_ip)
    if not norm_ip:
        raise IPGateError("IP_UNVERIFIED", "无效的出口 IP", 422)
    clean_pid = str(profile_id or "").strip()
    if not clean_pid:
        raise IPGateError("INVALID_PROFILE", "profile_id 不能为空", 422)
    clean_plat = str(platform or "").strip()
    clean_hint = str(account_hint or "").strip()
    now = now_dt or _utc_now()
    now_iso = _fmt_ts(now) or db.now()
    subnet24 = compute_subnet24(norm_ip)
    _reap_expired_locked(conn, now)

    row = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    if row is not None:
        st = row["status"]
        if st == "locked_permanent":
            raise IPGateError(
                "IP_ALREADY_CONSUMED",
                f"出口 IP {norm_ip} 已被永久锁定（环境 {row['locked_profile_id']}，平台 {row['locked_platform'] or '-'}），不可覆盖或再次绑定",
                409,
            )
        if st == "quarantined":
            raise IPGateError(
                "IP_QUARANTINED",
                f"出口 IP {norm_ip} 当前处于隔离冷却期，不可直接永久绑定",
                409,
            )
        if st == "leased":
            if lease_token and str(row["lease_token"] or "") != lease_token:
                raise IPGateError("IP_LEASE_TOKEN_MISMATCH", "租约令牌不匹配", 409)
            if str(row["lease_profile_id"] or "") not in ("", clean_pid):
                raise IPGateError(
                    "IP_LEASED_BY_OTHER",
                    f"出口 IP {norm_ip} 当前正被环境 {row['lease_profile_id']} 租用",
                    409,
                )

    conn.execute(
        """
        INSERT INTO ip_registry_ledger (
          exit_ip, subnet24, status, lease_token, lease_profile_id, lease_task_id, lease_platform,
          lease_expires_at, target_reached, locked_profile_id, locked_platform, locked_account_hint,
          locked_at, cooldown_until, quarantine_reason, attribution_code, updated_at
        ) VALUES (?, ?, 'locked_permanent', '', '', '', '', NULL, 1, ?, ?, ?, ?, NULL, '', '', ?)
        ON CONFLICT(exit_ip) DO UPDATE SET
          status = 'locked_permanent',
          lease_token = '',
          lease_profile_id = '',
          lease_task_id = '',
          lease_platform = '',
          lease_expires_at = NULL,
          target_reached = 1,
          locked_profile_id = excluded.locked_profile_id,
          locked_platform = excluded.locked_platform,
          locked_account_hint = excluded.locked_account_hint,
          locked_at = excluded.locked_at,
          cooldown_until = NULL,
          quarantine_reason = '',
          attribution_code = '',
          updated_at = excluded.updated_at
        WHERE ip_registry_ledger.status != 'locked_permanent'
        """,
        (norm_ip, subnet24, clean_pid, clean_plat, clean_hint, now_iso, now_iso),
    )
    updated = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    return _row_to_dict(updated) or {}


def lock_exit_ip_permanent(
    exit_ip: str,
    profile_id: str,
    platform: str,
    account_hint: str = "",
    *,
    lease_token: str = "",
    now_dt: datetime | None = None,
    conn: sqlite3.Connection | None = None,
) -> dict[str, Any]:
    """Permanently lock an exit IP to one profile/account (immutable across platforms)."""
    if conn is not None:
        return _lock_permanent_impl(
            conn,
            exit_ip=exit_ip,
            profile_id=profile_id,
            platform=platform,
            account_hint=account_hint,
            lease_token=lease_token,
            now_dt=now_dt,
        )
    with db.session() as own_conn:
        return _lock_permanent_impl(
            own_conn,
            exit_ip=exit_ip,
            profile_id=profile_id,
            platform=platform,
            account_hint=account_hint,
            lease_token=lease_token,
            now_dt=now_dt,
        )


def release_quarantined_ip(
    exit_ip: str,
    *,
    reason: str = "",
    actor: str = "admin",
    now_dt: datetime | None = None,
) -> dict[str, Any]:
    """Manually release a quarantined IP back to ``available`` (rejects locked_permanent)."""
    norm_ip = normalize_ip(exit_ip)
    if not norm_ip:
        raise IPGateError("IP_UNVERIFIED", "无效的出口 IP", 422)
    now = now_dt or _utc_now()
    now_iso = _fmt_ts(now) or db.now()

    with db.session() as conn:
        _ensure_immediate(conn)
        row = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
        if row is None:
            raise IPGateError("IP_NOT_FOUND", f"台账中不存在出口 IP {norm_ip}", 404)
        st = row["status"]
        if st == "locked_permanent":
            raise IPGateError(
                "IP_ALREADY_CONSUMED",
                f"出口 IP {norm_ip} 已永久绑定至环境 {row['locked_profile_id']}，禁止人工释放",
                409,
            )
        if st == "leased":
            # Reap if expired before deciding whether it is actively leased.
            _reap_expired_locked(conn, now)
            row = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
            if row is not None and row["status"] == "leased":
                raise IPGateError("IP_LEASED_ACTIVE", f"出口 IP {norm_ip} 当前仍有活跃租约", 409)

        conn.execute(
            """
            UPDATE ip_registry_ledger
               SET status = 'available',
                   lease_token = '',
                   lease_profile_id = '',
                   lease_task_id = '',
                   lease_platform = '',
                   lease_expires_at = NULL,
                   target_reached = 0,
                   cooldown_until = NULL,
                   quarantine_reason = '',
                   attribution_code = '',
                   updated_at = ?
             WHERE exit_ip = ? AND status != 'locked_permanent'
            """,
            (now_iso, norm_ip),
        )
        updated = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
        result = _row_to_dict(updated) or {}

    db.log(
        "ipguard.ledger_release",
        norm_ip,
        {"reason": str(reason or "").strip()[:200], "actor": str(actor or "admin")[:64]},
    )
    return result


def list_ledger(
    *,
    status: str = "",
    subnet24: str = "",
    limit: int = 200,
    now_dt: datetime | None = None,
) -> list[dict[str, Any]]:
    eff_limit = max(1, min(int(limit or 200), 1000))
    clauses: list[str] = []
    params: list[Any] = []
    clean_status = str(status or "").strip().lower()
    if clean_status:
        if clean_status not in VALID_LEDGER_STATUSES:
            raise IPGateError("INVALID_STATUS", f"未知台账状态：{clean_status}", 422)
        clauses.append("status = ?")
        params.append(clean_status)
    clean_sub = str(subnet24 or "").strip()
    if clean_sub:
        clauses.append("subnet24 = ?")
        params.append(clean_sub)

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    with db.session() as conn:
        _ensure_immediate(conn)
        _reap_expired_locked(conn, now_dt)
        rows = conn.execute(
            f"SELECT * FROM ip_registry_ledger {where_sql} ORDER BY updated_at DESC, exit_ip ASC LIMIT ?",
            (*params, eff_limit),
        ).fetchall()
    return [_row_to_dict(r) or {} for r in rows]


def check_pre_launch_ip_gate(
    conn: sqlite3.Connection,
    profile_row: sqlite3.Row | dict[str, Any],
    proxy_row: sqlite3.Row | dict[str, Any] | None,
    *,
    registration_mode: bool = False,
    update_launch_timestamp: bool = False,
    now_dt: datetime | None = None,
) -> None:
    """Enforce global 1-IP=1-Account + quarantine + /24 subnet gating inside ``launcher.launch()``.

    Non-registration existing launches with no proxy, no ``exit_ip``, or an IP not
    present in ``ip_registry_ledger`` (with no active/recent ``/24`` ledger sibling)
    pass unchanged so legacy workflows remain 100% compatible.
    """
    from . import launcher

    pid = str(profile_row["id"])
    if proxy_row is None:
        if registration_mode:
            raise launcher.LaunchError(
                "IP_UNVERIFIED",
                "注册模式必须绑定已验证出口 IP 的代理，已阻止本机直连启动",
                422,
            )
        return

    raw_exit_ip = str(proxy_row.get("exit_ip") or "").strip()
    norm_ip = normalize_ip(raw_exit_ip)
    if not norm_ip:
        if registration_mode:
            raise launcher.LaunchError(
                "IP_UNVERIFIED",
                "当前代理尚未解析出有效的公网出口 IP，注册模式已拦截启动",
                422,
            )
        return

    subnet24 = compute_subnet24(norm_ip)
    now = now_dt or _utc_now()
    now_iso = _fmt_ts(now) or db.now()

    _ensure_immediate(conn)
    _reap_expired_locked(conn, now)

    row = conn.execute("SELECT * FROM ip_registry_ledger WHERE exit_ip = ?", (norm_ip,)).fetchone()
    if row is not None:
        st = row["status"]
        if st == "locked_permanent":
            locked_pid = str(row["locked_profile_id"] or "")
            if locked_pid != pid:
                raise launcher.LaunchError(
                    "IP_ALREADY_CONSUMED",
                    f"IPGate 拦截：出口 IP {norm_ip} 已永久绑定至环境 {locked_pid}（平台：{row['locked_platform'] or '-'}），严禁跨环境复用",
                    409,
                )
            if registration_mode:
                raise launcher.LaunchError(
                    "IP_ALREADY_CONSUMED",
                    f"IPGate 拦截：出口 IP {norm_ip} 已在本环境完成永久消费绑定，严禁执行第二次注册",
                    409,
                )
        elif st == "quarantined":
            raise launcher.LaunchError(
                "IP_QUARANTINED",
                f"IPGate 拦截：出口 IP {norm_ip} 正在隔离冷却期（原因：{row['quarantine_reason'] or '风控隔离'}，解封时间：{row['cooldown_until'] or '-'}）",
                409,
            )
        elif st == "leased":
            lease_pid = str(row["lease_profile_id"] or "")
            if lease_pid and lease_pid != pid:
                raise launcher.LaunchError(
                    "IP_LEASED_BY_OTHER",
                    f"IPGate 拦截：出口 IP {norm_ip} 正被环境 {lease_pid} 租用中",
                    409,
                )

    try:
        _check_subnet24_limits_locked(
            conn,
            exit_ip=norm_ip,
            subnet24=subnet24,
            profile_id=pid,
            registration_mode=registration_mode,
            now_dt=now,
            existing_row=row,
        )
    except IPGateError as exc:
        raise launcher.LaunchError(exc.code, exc.message, exc.status) from exc

    if update_launch_timestamp:
        if row is not None:
            conn.execute(
                "UPDATE ip_registry_ledger SET last_launch_at = ?, updated_at = ? WHERE exit_ip = ?",
                (now_iso, now_iso, norm_ip),
            )
        elif registration_mode:
            conn.execute(
                """
                INSERT INTO ip_registry_ledger (
                  exit_ip, subnet24, status, last_launch_at, updated_at
                ) VALUES (?, ?, 'available', ?, ?)
                """,
                (norm_ip, subnet24, now_iso, now_iso),
            )

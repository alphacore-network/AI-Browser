"""Durable state transitions shared by the two local schedulers."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
from typing import Any

from moltskin._platforms import current as host_platform

from . import config, db, secret_store

_log = logging.getLogger(__name__)
REVIEW_MESSAGE = "发布结果待核对。请先在平台检查是否已发布，核对前禁止重新发送。"


def is_moltskin_owner_alive(pid: int | None) -> bool:
    """Return True iff ``pid`` is alive and belongs to this process or another Moltskin process.

    Guards against OS PID recycling after a crash/reboot where a dead supervisor's PID was
    reassigned to an unrelated application, which would otherwise keep ``run_owner`` or
    ``owner_pid`` stuck indefinitely.
    """
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    if not host_platform.pid_alive(pid):
        return False
    try:
        cmd = host_platform.process_command(pid)
    except OSError:
        # Process inspection failed transiently; fail safe and assume owner is still alive.
        return True
    if not cmd:
        return False
    return "moltskin" in cmd.lower()


class TaskConflict(ValueError):
    """The requested operation no longer applies to the current task."""


def _marker(task_id: str, version: int) -> Path:
    key = hashlib.sha256(task_id.encode()).hexdigest()
    return config.DATA_DIR / "pending-post-reviews" / f"{key}-{version}.json"


def finish_calendar_task(task_id: str, version: int, status: str, summary: str, *,
                         evidence: str = "", review: bool = False) -> None:
    """Only report completion once the claimed version is durably updated."""
    now = db.now()
    with db.session() as conn:
        updated = conn.execute(
            "UPDATE ops_calendar_tasks SET status=?, last_run_at=?, result_summary=?, evidence_screenshot=?, "
            "review_required=?, run_owner=0, version=version+1, updated_at=? "
            "WHERE id=? AND status='running' AND version=?",
            (status, now, summary[:300], evidence, int(review), now, task_id, version),
        )
        if updated.rowcount != 1:
            raise TaskConflict("排期已发生变化，本次执行结果未写入，请核对。")


def require_post_review(task_id: str, version: int, evidence: str) -> dict[str, Any]:
    """Never turn a possible external side effect into an ordinary retry."""
    try:
        finish_calendar_task(task_id, version, "pending_approval", REVIEW_MESSAGE, evidence=evidence, review=True)
    except Exception:
        # The previously committed running claim is itself a durable no-retry guard.
        # A marker lets us recover in this process after a transient storage error.
        _log.exception("Unable to record pending review for task %s v%s", task_id, version)
        try:
            secret_store._write_atomic_bytes(
                _marker(task_id, version),
                json.dumps({"task_id": task_id, "version": version}).encode(),
            )
        except OSError:
            _log.exception("Could not store local recovery marker for task %s", task_id)
    return {"task_id": task_id, "status": "pending_approval", "review_required": True,
            "summary": REVIEW_MESSAGE, "evidence_screenshot": evidence}


def resolve_post_review(task_id: str, version: int, published: bool) -> dict[str, Any]:
    """Record an operator's decision. Neither decision performs a browser action."""
    status = "completed" if published else "draft"
    summary = "人工核对已发布" if published else "人工核对未发布，已转回草稿"
    with db.session() as conn:
        cur = conn.execute(
            "UPDATE ops_calendar_tasks SET status=?, review_required=0, result_summary=?, "
            "version=version+1, updated_at=? WHERE id=? AND status='pending_approval' "
            "AND review_required=1 AND version=?",
            (status, summary, db.now(), task_id, version),
        )
        if cur.rowcount != 1:
            raise TaskConflict("待核对记录已变化，请刷新后重试")
    return {"task_id": task_id, "status": status, "summary": summary, "review_required": False}


def recover_interrupted(*, markers_only: bool = False) -> None:
    """Recover an abandoned run without submitting it to an external service again."""
    if markers_only and not (config.DATA_DIR / "pending-post-reviews").is_dir():
        return
    processed = []
    with db.session() as conn:
        now = db.now()
        rows = conn.execute(
            "SELECT id, version, run_owner, task_type FROM ops_calendar_tasks WHERE status='running'"
        ).fetchall()
        for row in rows:
            marker = _marker(row["id"], row["version"])
            has_marker = marker.is_file()
            if not has_marker and (markers_only or is_moltskin_owner_alive(row["run_owner"])):
                continue
            post = row["task_type"] == "post"
            changed = conn.execute(
                "UPDATE ops_calendar_tasks SET status=?, review_required=?, result_summary=?, "
                "version=version+1, run_owner=0, updated_at=? WHERE id=? AND status='running' AND version=?",
                ("pending_approval" if post else "failed", int(post), REVIEW_MESSAGE if post else "任务执行中断，请核对",
                 now, row["id"], row["version"]),
            )
            if changed.rowcount == 1 and has_marker:
                processed.append(marker)
        if not markers_only:
            for row in conn.execute("SELECT id,version,run_owner FROM schedules WHERE run_owner!=0").fetchall():
                if is_moltskin_owner_alive(row["run_owner"]):
                    continue
                conn.execute(
                    "UPDATE schedules SET enabled=0, run_owner=0, version=version+1, updated_at=?, last_result=? "
                    "WHERE id=? AND version=? AND run_owner=?",
                    (now, json.dumps({"summary": "上次执行中断，请核对后再启用"}, ensure_ascii=False),
                     row["id"], row["version"], row["run_owner"]),
                )
            _recover_registration_and_ip_leases(conn, now)
    for marker in processed:
        try:
            marker.unlink(missing_ok=True)
        except OSError:
            _log.warning("Failed to remove completed review marker %s", marker.name)


def _parse_iso_utc(raw: str | None) -> datetime | None:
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


def _recover_registration_and_ip_leases(conn, now_iso: str) -> None:
    """Recover interrupted registration tasks/attempts, IP leases, and orphan draft profiles."""
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    now_dt = datetime.now(timezone.utc)
    cd_row = conn.execute("SELECT value FROM settings WHERE key='ipguard_quarantine_cooldown_sec'").fetchone()
    try:
        cooldown_sec = max(1, int(json.loads(cd_row[0]))) if cd_row else 86400
    except (TypeError, ValueError, json.JSONDecodeError):
        cooldown_sec = 86400
    cooldown_until = (now_dt + timedelta(seconds=cooldown_sec)).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        from . import reg_orchestrator
        active_attempt_ids = reg_orchestrator.active_attempt_ids()
        active_task_ids = reg_orchestrator.active_task_ids()
    except Exception:  # noqa: BLE001
        active_attempt_ids = set()
        active_task_ids = set()

    recovered_task_failures: dict[str, int] = {}
    orphan_dirs: list[Path] = []

    if "reg_attempts" in tables:
        stale_attempts = conn.execute(
            "SELECT * FROM reg_attempts WHERE status IN ('queued','preflight','running','awaiting_takeover')"
        ).fetchall()
        for att in stale_attempts:
            att_id = str(att["id"])
            if att_id in active_attempt_ids:
                continue
            tid = str(att["task_id"])
            att_target_reached = int(att["target_reached"] or 0)
            conn.execute(
                "UPDATE reg_attempts "
                "SET status='failed', "
                "    attribution_code=COALESCE(NULLIF(attribution_code,''), 'CRASH_INTERRUPTED'), "
                "    error_message=COALESCE(NULLIF(error_message,''), '服务重启或异常中断'), "
                "    finished_at=COALESCE(finished_at, ?), "
                "    updated_at=? "
                "WHERE id=?",
                (now_iso, now_iso, att_id),
            )
            recovered_task_failures[tid] = recovered_task_failures.get(tid, 0) + 1

            if "reg_takeovers" in tables:
                conn.execute(
                    "UPDATE reg_takeovers SET status='timeout', resolved_at=COALESCE(resolved_at, ?) "
                    "WHERE attempt_id=? AND status='pending'",
                    (now_iso, att_id),
                )

            exit_ip = str(att["exit_ip"] or "").strip()
            if exit_ip and "ip_registry_ledger" in tables:
                led = conn.execute(
                    "SELECT status, target_reached FROM ip_registry_ledger WHERE exit_ip=?",
                    (exit_ip,),
                ).fetchone()
                if led is not None and led["status"] == "leased":
                    reached = bool(att_target_reached == 1 or int(led["target_reached"] or 0) == 1)
                    if reached:
                        conn.execute(
                            "UPDATE ip_registry_ledger "
                            "SET status='quarantined', lease_token='', lease_profile_id='', "
                            "    lease_task_id='', lease_platform='', lease_expires_at=NULL, "
                            "    target_reached=1, cooldown_until=?, quarantine_reason='crash_interrupted', "
                            "    attribution_code='CRASH_INTERRUPTED', updated_at=? "
                            "WHERE exit_ip=? AND status='leased'",
                            (cooldown_until, now_iso, exit_ip),
                        )
                    else:
                        conn.execute(
                            "UPDATE ip_registry_ledger "
                            "SET status='available', lease_token='', lease_profile_id='', "
                            "    lease_task_id='', lease_platform='', lease_expires_at=NULL, "
                            "    target_reached=0, updated_at=? "
                            "WHERE exit_ip=? AND status='leased'",
                            (now_iso, exit_ip),
                        )

            if att["email_id"] and "reg_emails" in tables:
                conn.execute(
                    "UPDATE reg_emails SET status='available', bound_profile_id='', bound_platform='', updated_at=? "
                    "WHERE id=? AND status='leased'",
                    (now_iso, att["email_id"]),
                )
            if att["phone_id"] and "reg_phones" in tables:
                conn.execute(
                    "UPDATE reg_phones SET status='available', bound_profile_id='', bound_platform='', updated_at=? "
                    "WHERE id=? AND status='leased'",
                    (now_iso, att["phone_id"]),
                )

            pid = str(att["profile_id"] or "").strip()
            if pid:
                prof = conn.execute("SELECT id, status, user_data_dir FROM profiles WHERE id=?", (pid,)).fetchone()
                has_active_sess = bool(
                    conn.execute(
                        "SELECT 1 FROM sessions WHERE profile_id=? AND state IN ('starting','running','stopping')",
                        (pid,),
                    ).fetchone()
                )
                is_locked = bool(
                    "ip_registry_ledger" in tables
                    and conn.execute(
                        "SELECT 1 FROM ip_registry_ledger WHERE locked_profile_id=? AND status='locked_permanent'",
                        (pid,),
                    ).fetchone()
                )
                if prof is not None and prof["status"] == "draft" and not has_active_sess and not is_locked:
                    conn.execute("DELETE FROM profiles WHERE id=? AND status='draft'", (pid,))
                    if prof["user_data_dir"]:
                        orphan_dirs.append(Path(prof["user_data_dir"]))

    if "reg_tasks" in tables:
        for row in conn.execute("SELECT id FROM reg_tasks WHERE status IN ('queued','running')").fetchall():
            tid = str(row["id"])
            if tid in active_task_ids:
                continue
            inc = recovered_task_failures.get(tid, 0)
            conn.execute(
                "UPDATE reg_tasks SET status='failed', failed_count=failed_count+?, updated_at=? WHERE id=?",
                (inc, now_iso, tid),
            )

    if "ip_registry_ledger" in tables:
        for led in conn.execute(
            "SELECT exit_ip, lease_expires_at, target_reached FROM ip_registry_ledger WHERE status='leased'"
        ).fetchall():
            exp_dt = _parse_iso_utc(led["lease_expires_at"])
            if exp_dt is None or exp_dt > now_dt:
                continue
            if int(led["target_reached"] or 0) == 1:
                conn.execute(
                    "UPDATE ip_registry_ledger "
                    "SET status='quarantined', lease_token='', lease_profile_id='', "
                    "    lease_task_id='', lease_platform='', lease_expires_at=NULL, "
                    "    cooldown_until=?, quarantine_reason=COALESCE(NULLIF(quarantine_reason,''), 'crash_interrupted'), "
                    "    attribution_code=COALESCE(NULLIF(attribution_code,''), 'CRASH_INTERRUPTED'), updated_at=? "
                    "WHERE exit_ip=? AND status='leased'",
                    (cooldown_until, now_iso, led["exit_ip"]),
                )
            else:
                conn.execute(
                    "UPDATE ip_registry_ledger "
                    "SET status='available', lease_token='', lease_profile_id='', "
                    "    lease_task_id='', lease_platform='', lease_expires_at=NULL, "
                    "    target_reached=0, updated_at=? "
                    "WHERE exit_ip=? AND status='leased'",
                    (now_iso, led["exit_ip"]),
                )

    profiles_root = config.PROFILES_DIR.resolve()
    for d in orphan_dirs:
        try:
            resolved = d.resolve()
            if resolved != profiles_root and profiles_root in resolved.parents and resolved.exists():
                shutil.rmtree(resolved, ignore_errors=True)
        except OSError:
            pass

"""IPGuard-Core Sidecar lifecycle, proxy evaluation runs, artifacts, and /24 subnet summary API."""

from __future__ import annotations

import json
import os
import re
import secrets
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Response
from pydantic import BaseModel, Field

from ..core import db, ipguard_gate, ipguard_sidecar, memory_governor, proxy_bridge, proxy_checker
from ..core.ipguard_client import IPGuardClientError

router = APIRouter(tags=["ipguard"])

_SAFE_ARTIFACT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,100}$")
_SAFE_RUN_ID_RE = re.compile(r"^[a-zA-Z0-9_-]{1,80}$")


class IPGuardConfigUpdate(BaseModel):
    model_config = {"extra": "forbid"}
    mode: Literal["sidecar", "remote", "disabled"] | None = None
    remote_url: str | None = Field(default=None, max_length=512)
    remote_token: str | None = Field(default=None, max_length=512)
    clear_remote_token: bool = False
    intel_keys: dict[str, str | None] | None = None


class IPGuardRunsSubmitRequest(BaseModel):
    model_config = {"extra": "forbid"}
    proxy_ids: list[str] = Field(min_length=1, max_length=50)
    mode: Literal["l1", "l2", "l3", "overview", "full", "public", "claude_api"] = "overview"
    force: bool = False
    channel: Literal["ipinfo", "google", "decodo", "ipapi", "ipify"] | None = None


class IPGuardRunDecisionRequest(BaseModel):
    model_config = {"extra": "forbid"}
    decision: Literal["accept", "reject", "accepted", "rejected"]
    note: str = Field(default="", max_length=500)


class IPGuardLedgerReleaseRequest(BaseModel):
    model_config = {"extra": "forbid"}
    reason: str = Field(default="", max_length=200)


class IPGuardProbeSlotAcquireRequest(BaseModel):
    model_config = {"extra": "forbid"}
    slot_id: str = Field(min_length=1, max_length=120)
    ttl_sec: int = Field(default=300, ge=10, le=1800)
    force_evict_idle: bool = False


class IPGuardProbeSlotReleaseRequest(BaseModel):
    model_config = {"extra": "forbid"}
    slot_id: str = Field(min_length=1, max_length=120)


def _require_client():
    client = ipguard_sidecar.get_client()
    if client is None:
        raise HTTPException(
            503,
            detail={
                "code": "IPGUARD_UNAVAILABLE",
                "message": "IPGuard 深度评估引擎尚未运行，请检查 Sidecar 状态或配置",
            },
        )
    return client


def _safe_json_obj(raw: Any, default: Any) -> Any:
    if not raw:
        return default
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, type(default)) else default
    except (TypeError, ValueError):
        return default


def _proxy_projection_payload(row: Any) -> dict[str, Any]:
    keys = set(row.keys())
    exit_ip = str(row["exit_ip"] or "").strip() if "exit_ip" in keys else ""
    subnet24 = (str(row["ipguard_subnet24"] or "").strip() if "ipguard_subnet24" in keys else "") or (
        ipguard_sidecar.compute_subnet24(exit_ip)
    )
    return {
        "proxy_id": row["id"],
        "exit_ip": exit_ip,
        "ipguard_run_id": (row["ipguard_run_id"] if "ipguard_run_id" in keys else "") or "",
        "ipguard_verdict": (row["ipguard_verdict"] if "ipguard_verdict" in keys else "") or "",
        "ipguard_score": row["ipguard_score"] if "ipguard_score" in keys else None,
        "ipguard_dimensions": _safe_json_obj(
            row["ipguard_dimensions_json"] if "ipguard_dimensions_json" in keys else "{}", {}
        ),
        "ipguard_l1_status": (row["ipguard_l1_status"] if "ipguard_l1_status" in keys else "") or "",
        "ipguard_l2_status": (row["ipguard_l2_status"] if "ipguard_l2_status" in keys else "") or "",
        "ipguard_l3_status": (row["ipguard_l3_status"] if "ipguard_l3_status" in keys else "") or "",
        "ipguard_subnet24": subnet24,
        "ipguard_asn": int(row["ipguard_asn"] or 0) if "ipguard_asn" in keys else 0,
        "ipguard_mode_tag": (row["ipguard_mode_tag"] if "ipguard_mode_tag" in keys else "direct") or "direct",
        "ipguard_platform_checks": _safe_json_obj(
            row["ipguard_platform_checks_json"] if "ipguard_platform_checks_json" in keys else "{}", {}
        ),
        "ipguard_artifacts": _safe_json_obj(
            row["ipguard_artifacts_json"] if "ipguard_artifacts_json" in keys else "[]", []
        ),
        "ipguard_checked_at": row["ipguard_checked_at"] if "ipguard_checked_at" in keys else None,
    }


@router.get("/api/v1/ipguard/status")
def get_ipguard_status():
    return {"data": ipguard_sidecar.status()}


@router.get("/api/v1/ipguard/config")
def get_ipguard_config():
    return {"data": ipguard_sidecar.get_ipguard_config_masked()}


@router.put("/api/v1/ipguard/config")
def update_ipguard_config(payload: IPGuardConfigUpdate):
    try:
        cfg = ipguard_sidecar.save_ipguard_config(
            mode=payload.mode,
            remote_url=payload.remote_url,
            remote_token=payload.remote_token,
            clear_remote_token=payload.clear_remote_token,
            intel_keys=payload.intel_keys,
        )
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_IPGUARD_CONFIG", "message": str(exc)}) from exc

    should_apply = (
        cfg["mode"] in ("remote", "disabled")
        or not os.environ.get("PYTEST_CURRENT_TEST")
        or os.environ.get("MOLTSKIN_START_IPGUARD_IN_TESTS") == "1"
        or ipguard_sidecar.sidecar_manager.sidecar_pid() is not None
    )
    if should_apply:
        ipguard_sidecar.restart()
    db.log("ipguard.config_update", None, {"mode": cfg["mode"]})
    return {"data": cfg}


@router.post("/api/v1/ipguard/sidecar/restart")
def restart_ipguard_sidecar():
    status = ipguard_sidecar.restart()
    db.log("ipguard.sidecar_restart", None, {"healthy": status.get("healthy"), "mode": status.get("mode")})
    return {"data": status}


@router.get("/api/v1/ipguard/projections")
def list_ipguard_projections():
    with db.session() as conn:
        rows = conn.execute("SELECT * FROM proxies ORDER BY created_at DESC").fetchall()
    items = [_proxy_projection_payload(r) for r in rows]
    return {"data": {"items": items, "by_proxy_id": {i["proxy_id"]: i for i in items}}}


@router.post("/api/v1/ipguard/runs", status_code=202)
def submit_ipguard_runs(payload: IPGuardRunsSubmitRequest):
    client = _require_client()
    clean_ids = list(dict.fromkeys(str(x).strip() for x in payload.proxy_ids if str(x).strip()))
    if not clean_ids:
        raise HTTPException(422, detail={"code": "EMPTY_PROXIES", "message": "请先选择至少一条代理"})

    with db.session() as conn:
        placeholders = ",".join("?" for _ in clean_ids)
        rows = conn.execute(f"SELECT * FROM proxies WHERE id IN ({placeholders})", clean_ids).fetchall()
    by_id = {str(r["id"]): dict(r) for r in rows}

    sidecar_pid = ipguard_sidecar.sidecar_manager.sidecar_pid()
    allowed_pids = [sidecar_pid] if sidecar_pid else None

    prepared: list[tuple[str, dict[str, Any], proxy_bridge.ManagedRelayHandle | None]] = []
    errors: list[dict[str, str]] = []
    for pid in clean_ids:
        px = by_id.get(pid)
        if px is None:
            errors.append({"proxy_id": pid, "error": "代理不存在"})
            continue
        try:
            item, handle, _probe = proxy_checker.prepare_ipguard_import_item(
                px,
                channel=payload.channel,
                allowed_pids=allowed_pids,
            )
            prepared.append((pid, item, handle))
        except ValueError as exc:
            errors.append({"proxy_id": pid, "error": str(exc)})

    if not prepared:
        raise HTTPException(
            422,
            detail={
                "code": "IPGUARD_PREPARE_FAILED",
                "message": errors[0]["error"] if errors else "没有可提交评估的代理节点",
                "errors": errors,
            },
        )

    # Go's importTx rejects duplicate `address` within the same ImportItem array;
    # partition into sub-batches where each sub-batch has unique addresses.
    sub_batches: list[list[tuple[str, dict[str, Any], proxy_bridge.ManagedRelayHandle | None]]] = []
    for entry in prepared:
        addr = entry[1]["address"]
        placed = False
        for grp in sub_batches:
            if all(e[1]["address"] != addr for e in grp):
                grp.append(entry)
                placed = True
                break
        if not placed:
            sub_batches.append([entry])

    all_runs: list[dict[str, Any]] = []
    all_skipped: list[dict[str, Any]] = []
    batch_ids: list[str] = []

    for idx, grp in enumerate(sub_batches):
        items = [e[1] for e in grp]
        idem = f"m1-{secrets.token_hex(6)}-{idx}"
        try:
            if payload.force:
                client.import_items(items, mode="import_only", idempotency_key=f"{idem}-imp")
                addresses = [it["address"] for it in items]
                batch_resp = client.create_runs(
                    addresses,
                    mode=payload.mode,
                    force=True,
                    idempotency_key=idem,
                )
            else:
                batch_resp = client.import_items(items, mode=payload.mode, idempotency_key=idem)
        except IPGuardClientError as exc:
            for _, _, h in grp:
                if h is not None:
                    h.close()
            if exc.status_code == 409 and isinstance(exc.detail, list):
                all_skipped.extend(exc.detail)
                continue
            raise HTTPException(
                exc.status_code if 400 <= exc.status_code < 500 else 502,
                detail={"code": exc.code, "message": exc.message, "skipped": exc.detail},
            ) from exc

        if isinstance(batch_resp, dict):
            if batch_resp.get("id"):
                batch_ids.append(str(batch_resp["id"]))
            runs = batch_resp.get("runs") or []
            skipped = batch_resp.get("skipped") or []
            all_runs.extend(runs)
            all_skipped.extend(skipped)

            addr_to_entry = {e[1]["address"]: e for e in grp}
            bound_relay_ids: set[str] = set()
            for run in runs:
                if not isinstance(run, dict):
                    continue
                addr = str(run.get("address") or "")
                matched = addr_to_entry.get(addr)
                if matched:
                    pid_m, item_m, handle_m = matched
                    mtag = "bridged_relay" if item_m.get("bridged_relay") else "direct"
                    proxy_checker.sync_ipguard_result_to_proxy(pid_m, run, mode_tag=mtag)
                    run_id_m = str(run.get("id") or "")
                    rstatus_m = str(run.get("status") or "").lower()
                    if handle_m is not None and run_id_m and rstatus_m not in ("completed", "failed", "cancelled"):
                        if proxy_bridge.bind_managed_relay_to_run(handle_m.relay_id, run_id_m):
                            bound_relay_ids.add(handle_m.relay_id)
            for _, _, h in grp:
                if h is not None and h.relay_id not in bound_relay_ids:
                    h.close()

    db.log(
        "ipguard.runs_submit",
        None,
        {"mode": payload.mode, "submitted": len(all_runs), "skipped": len(all_skipped)},
    )
    return {
        "data": {
            "batch_ids": batch_ids,
            "runs": all_runs,
            "skipped": all_skipped,
            "errors": errors,
        }
    }


@router.get("/api/v1/ipguard/runs")
def list_ipguard_runs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    sync: bool = Query(default=True),
):
    client = ipguard_sidecar.get_client()
    if client is None:
        return {"data": {"available": False, "runs": [], "total": 0, "counts": {}}}
    try:
        page = client.list_runs(limit=limit, offset=offset)
    except IPGuardClientError as exc:
        raise HTTPException(exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc

    if sync:
        for run in page.get("runs") or []:
            if isinstance(run, dict):
                ipguard_sidecar.project_run_to_proxies(run)
    return {"data": {"available": True, **page}}


@router.get("/api/v1/ipguard/runs/{run_id}")
def get_ipguard_run(run_id: str, sync: bool = Query(default=True)):
    if not _SAFE_RUN_ID_RE.fullmatch(run_id):
        raise HTTPException(422, detail={"code": "INVALID_RUN_ID", "message": "无效的 run_id"})
    client = _require_client()
    try:
        run = client.get_run(run_id)
    except IPGuardClientError as exc:
        raise HTTPException(exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc
    if sync and isinstance(run, dict):
        ipguard_sidecar.project_run_to_proxies(run)
    if isinstance(run, dict) and str(run.get("status") or "").lower() in ("completed", "failed", "cancelled"):
        proxy_bridge.release_managed_relays_for_run(run_id)
    return {"data": run}


@router.post("/api/v1/ipguard/runs/{run_id}/decision")
def decide_ipguard_run(run_id: str, payload: IPGuardRunDecisionRequest):
    if not _SAFE_RUN_ID_RE.fullmatch(run_id):
        raise HTTPException(422, detail={"code": "INVALID_RUN_ID", "message": "无效的 run_id"})
    norm_decision = {"accept": "accepted", "reject": "rejected"}.get(payload.decision, payload.decision)
    eff_note = str(payload.note or "").strip() or f"operator {norm_decision} via panel"
    client = _require_client()
    try:
        decision = client.decide_run(run_id, norm_decision, eff_note)
    except IPGuardClientError as exc:
        raise HTTPException(exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc
    db.log("ipguard.run_decision", run_id, {"decision": norm_decision})
    return {"data": decision}


@router.get("/api/v1/ipguard/runs/{run_id}/artifacts/{name}")
def get_ipguard_artifact(run_id: str, name: str):
    if not _SAFE_RUN_ID_RE.fullmatch(run_id) or not _SAFE_ARTIFACT_RE.fullmatch(name):
        raise HTTPException(422, detail={"code": "INVALID_ARTIFACT_NAME", "message": "无效的截图名称"})
    client = _require_client()
    try:
        png_bytes, etag = client.get_artifact(run_id, name)
    except IPGuardClientError as exc:
        raise HTTPException(exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc

    headers = {
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
    }
    if etag:
        headers["ETag"] = etag
    return Response(content=png_bytes, media_type="image/png", headers=headers)


@router.get("/api/v1/ipguard/subnets")
def get_ipguard_subnets():
    """Aggregate /24 subnet summary from ``moltskin.db`` ``proxies`` and optional Go candidates."""
    with db.session() as conn:
        rows = conn.execute("SELECT * FROM proxies ORDER BY created_at DESC").fetchall()

    groups: dict[str, dict[str, Any]] = {}
    for row in rows:
        proj = _proxy_projection_payload(row)
        subnet = proj["ipguard_subnet24"] or ipguard_sidecar.compute_subnet24(proj["exit_ip"]) or "unverified"
        bucket = groups.get(subnet)
        if bucket is None:
            bucket = {
                "subnet24": subnet,
                "proxy_count": 0,
                "proxy_ids": [],
                "pass_count": 0,
                "review_count": 0,
                "fail_count": 0,
                "unchecked_count": 0,
                "scores": [],
                "asns": set(),
                "countries": set(),
                "bridged_count": 0,
            }
            groups[subnet] = bucket
        bucket["proxy_count"] += 1
        bucket["proxy_ids"].append(proj["proxy_id"])
        verdict = proj["ipguard_verdict"]
        if verdict == "pass":
            bucket["pass_count"] += 1
        elif verdict == "review":
            bucket["review_count"] += 1
        elif verdict == "fail":
            bucket["fail_count"] += 1
        else:
            bucket["unchecked_count"] += 1
        if isinstance(proj["ipguard_score"], (int, float)):
            bucket["scores"].append(float(proj["ipguard_score"]))
        if proj["ipguard_asn"]:
            bucket["asns"].add(int(proj["ipguard_asn"]))
        if row["country"]:
            bucket["countries"].add(str(row["country"]).upper())
        if proj["ipguard_mode_tag"] == "bridged_relay":
            bucket["bridged_count"] += 1

    go_candidates_count = 0
    client = ipguard_sidecar.get_client()
    if client is not None:
        try:
            cands = client.list_candidates(limit=5000)
            go_candidates_count = len(cands)
        except IPGuardClientError:
            go_candidates_count = 0

    subnets_out: list[dict[str, Any]] = []
    for bucket in groups.values():
        scores = bucket.pop("scores")
        bucket["avg_score"] = round(sum(scores) / len(scores), 1) if scores else None
        bucket["asns"] = sorted(bucket["asns"])
        bucket["countries"] = sorted(bucket["countries"])
        subnets_out.append(bucket)

    subnets_out.sort(
        key=lambda b: (b["subnet24"] == "unverified", -b["proxy_count"], b["subnet24"])
    )
    return {
        "data": {
            "subnets": subnets_out,
            "total_subnets": len([s for s in subnets_out if s["subnet24"] != "unverified"]),
            "go_candidates_count": go_candidates_count,
        }
    }


@router.get("/api/v1/ipguard/ledger")
def list_ipguard_ledger(
    status: str = Query(default="", max_length=32),
    subnet24: str = Query(default="", max_length=32),
    limit: int = Query(default=200, ge=1, le=1000),
):
    try:
        items = ipguard_gate.list_ledger(status=status, subnet24=subnet24, limit=limit)
    except ipguard_gate.IPGateError as exc:
        raise HTTPException(exc.status, detail={"code": exc.code, "message": exc.message}) from exc
    return {"data": {"items": items, "count": len(items)}}


@router.post("/api/v1/ipguard/ledger/{exit_ip}/release")
def release_ipguard_ledger_entry(exit_ip: str, payload: IPGuardLedgerReleaseRequest | None = None):
    reason = payload.reason if payload is not None else ""
    try:
        row = ipguard_gate.release_quarantined_ip(exit_ip, reason=reason)
    except ipguard_gate.IPGateError as exc:
        raise HTTPException(exc.status, detail={"code": exc.code, "message": exc.message}) from exc
    return {"data": row}


@router.post("/api/v1/ipguard/probe-slots/acquire")
def acquire_ipguard_probe_slot(payload: IPGuardProbeSlotAcquireRequest):
    try:
        res = memory_governor.acquire_ephemeral_slot(
            payload.slot_id,
            ttl_sec=payload.ttl_sec,
            force_evict_idle=payload.force_evict_idle,
        )
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_SLOT", "message": str(exc)}) from exc
    if not res.get("acquired"):
        raise HTTPException(
            429,
            detail={
                "code": "PROBE_CAPACITY_UNAVAILABLE",
                "message": "并发上限已满且暂无可休眠的空闲窗口",
                "slot": res,
            },
        )
    return {"data": res}


@router.post("/api/v1/ipguard/probe-slots/release")
def release_ipguard_probe_slot(payload: IPGuardProbeSlotReleaseRequest):
    res = memory_governor.release_ephemeral_slot(payload.slot_id)
    return {"data": res}

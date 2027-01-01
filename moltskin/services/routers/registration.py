"""Automated account registration resource pool, batch tasks, SOP templates & Human Takeover API."""

from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field

from ..core import reg_attribution, reg_orchestrator, reg_resources, reg_templates, security

router = APIRouter(tags=["registration"])


class RegEmailsImportRequest(BaseModel):
    model_config = {"extra": "forbid"}
    lines: str | None = Field(default=None, max_length=200000)
    items: list[dict[str, Any]] | None = Field(default=None, max_length=500)
    default_provider: Literal["imap", "microsoft_graph", "webmail_profile"] = "imap"
    default_imap_host: str = Field(default="", max_length=255)
    default_imap_port: int = Field(default=993, ge=1, le=65535)
    default_imap_use_ssl: bool = True


class RegPhonesImportRequest(BaseModel):
    model_config = {"extra": "forbid"}
    lines: str | None = Field(default=None, max_length=200000)
    items: list[dict[str, Any]] | None = Field(default=None, max_length=500)
    default_country_code: str = Field(default="", max_length=8)
    default_provider_type: Literal["webhook", "custom_api", "twilio", "plugin"] = "webhook"
    default_provider_ref: str = Field(default="", max_length=512)


class RegPersonasGenerateRequest(BaseModel):
    model_config = {"extra": "forbid"}
    country_code: str = Field(default="US", max_length=8)
    count: int = Field(default=1, ge=1, le=100)
    locale: str | None = Field(default=None, max_length=24)
    timezone: str | None = Field(default=None, max_length=64)


class RegTaskCreateRequest(BaseModel):
    model_config = {"extra": "forbid"}
    name: str = Field(default="", max_length=120)
    platform: str = Field(min_length=1, max_length=64)
    template_key: str = Field(default="generic_custom", max_length=80)
    target_count: int = Field(default=1, ge=1, le=100)
    max_concurrency: int = Field(default=2, ge=1, le=20)
    auto_retry_clean_ip: bool = True
    takeover_timeout_sec: int = Field(default=300, ge=5, le=3600)
    options: dict[str, Any] = Field(default_factory=dict)
    start_async: bool = True


class RegTakeoverResolveRequest(BaseModel):
    model_config = {"extra": "forbid"}
    note: str = Field(default="", max_length=500)


class RegTemplateUpsertRequest(BaseModel):
    model_config = {"extra": "forbid"}
    key: str = Field(min_length=1, max_length=80)
    platform: str = Field(default="custom", max_length=64)
    vertical: Literal["ai", "social", "ecommerce", "custom"] = "custom"
    label: str = Field(default="", max_length=160)
    start_url: str = Field(default="about:blank", max_length=1024)
    steps: list[dict[str, Any]] = Field(min_length=1, max_length=100)
    challenge_hints: list[str] = Field(default_factory=list, max_length=50)
    success_hints: list[str] = Field(default_factory=list, max_length=50)
    distilled: bool = False


class RegTemplateDistillRequest(BaseModel):
    model_config = {"extra": "forbid"}
    attempt_id: str = Field(default="", max_length=80)
    key: str = Field(default="", max_length=80)
    platform: str = Field(default="", max_length=64)
    vertical: Literal["ai", "social", "ecommerce", "custom"] = "custom"
    label: str = Field(default="", max_length=160)
    start_url: str = Field(default="", max_length=1024)
    trace: list[dict[str, Any]] | None = Field(default=None, max_length=200)
    challenge_hints: list[str] | None = Field(default=None, max_length=50)
    success_hints: list[str] | None = Field(default=None, max_length=50)


def _enforce_global_pool_acl(request: Request) -> None:
    auth = getattr(request.state, "auth", None)
    allowed = security.allowed_profile_ids_for_auth(auth)
    if allowed is not None:
        raise HTTPException(
            403,
            detail={
                "code": "PROFILE_ACL_DENIED",
                "message": "受限环境白名单 token 不允许访问全局注册原料库",
            },
        )


@router.get("/api/v1/registration/emails")
def list_reg_emails(
    request: Request,
    status: str = Query(default="", max_length=32),
    limit: int = Query(default=200, ge=1, le=1000),
):
    _enforce_global_pool_acl(request)
    items = reg_resources.list_emails(status=status, limit=limit)
    return {"data": {"items": items}}


@router.post("/api/v1/registration/emails")
def import_reg_emails(request: Request, payload: RegEmailsImportRequest):
    _enforce_global_pool_acl(request)
    res = reg_resources.import_emails(
        items=payload.items,
        lines=payload.lines,
        default_provider=payload.default_provider,
        default_imap_host=payload.default_imap_host,
        default_imap_port=payload.default_imap_port,
        default_imap_use_ssl=payload.default_imap_use_ssl,
    )
    return {"data": res}


@router.delete("/api/v1/registration/emails/{email_id}")
def delete_reg_email(request: Request, email_id: str):
    _enforce_global_pool_acl(request)
    try:
        deleted = reg_resources.delete_email(email_id)
    except ValueError as exc:
        raise HTTPException(409, detail={"code": "RESOURCE_IN_USE", "message": str(exc)}) from exc
    if not deleted:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "邮箱资源不存在"})
    return {"data": {"deleted": True, "id": email_id}}


@router.get("/api/v1/registration/phones")
def list_reg_phones(
    request: Request,
    status: str = Query(default="", max_length=32),
    country_code: str = Query(default="", max_length=8),
    limit: int = Query(default=200, ge=1, le=1000),
):
    _enforce_global_pool_acl(request)
    items = reg_resources.list_phones(status=status, country_code=country_code, limit=limit)
    return {"data": {"items": items}}


@router.post("/api/v1/registration/phones")
def import_reg_phones(request: Request, payload: RegPhonesImportRequest):
    _enforce_global_pool_acl(request)
    res = reg_resources.import_phones(
        items=payload.items,
        lines=payload.lines,
        default_country_code=payload.default_country_code,
        default_provider_type=payload.default_provider_type,
        default_provider_ref=payload.default_provider_ref,
    )
    return {"data": res}


@router.delete("/api/v1/registration/phones/{phone_id}")
def delete_reg_phone(request: Request, phone_id: str):
    _enforce_global_pool_acl(request)
    try:
        deleted = reg_resources.delete_phone(phone_id)
    except ValueError as exc:
        raise HTTPException(409, detail={"code": "RESOURCE_IN_USE", "message": str(exc)}) from exc
    if not deleted:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "接码号码不存在"})
    return {"data": {"deleted": True, "id": phone_id}}


@router.get("/api/v1/registration/personas")
def list_reg_personas(
    country_code: str = Query(default="", max_length=8),
    limit: int = Query(default=200, ge=1, le=1000),
):
    items = reg_resources.list_personas(country_code=country_code, limit=limit)
    return {"data": {"items": items}}


@router.post("/api/v1/registration/personas/generate")
def generate_reg_personas(payload: RegPersonasGenerateRequest):
    items = reg_resources.generate_personas_batch(
        country_code=payload.country_code,
        count=payload.count,
        locale=payload.locale,
        timezone=payload.timezone,
    )
    return {"data": {"items": items}}


@router.get("/api/v1/registration/tasks")
def list_reg_tasks(
    status: str = Query(default="", max_length=32),
    limit: int = Query(default=100, ge=1, le=500),
):
    items = reg_orchestrator.list_tasks(status=status, limit=limit)
    return {"data": {"items": items}}


@router.post("/api/v1/registration/tasks", status_code=201)
def create_reg_task(payload: RegTaskCreateRequest):
    try:
        task = reg_orchestrator.create_and_start_task(
            name=payload.name or f"Reg-{payload.platform}",
            platform=payload.platform,
            template_key=payload.template_key,
            target_count=payload.target_count,
            max_concurrency=payload.max_concurrency,
            auto_retry_clean_ip=payload.auto_retry_clean_ip,
            takeover_timeout_sec=payload.takeover_timeout_sec,
            options=payload.options,
            start_async=payload.start_async,
        )
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_TASK", "message": str(exc)}) from exc
    return {"data": task}


@router.get("/api/v1/registration/tasks/{task_id}")
def get_reg_task(request: Request, task_id: str):
    allowed = security.allowed_profile_ids_for_auth(getattr(request.state, "auth", None))
    task = reg_orchestrator.get_task(task_id, allowed_profile_ids=allowed)
    if task is None:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": "注册任务不存在"})
    return {"data": task}


@router.post("/api/v1/registration/tasks/{task_id}/{action}")
def control_reg_task(task_id: str, action: Literal["pause", "cancel", "resume"]):
    try:
        if action == "pause":
            task = reg_orchestrator.pause_task(task_id)
        elif action == "resume":
            task = reg_orchestrator.resume_task(task_id)
        else:
            task = reg_orchestrator.cancel_task(task_id)
    except KeyError as exc:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": str(exc)}) from exc
    except ValueError as exc:
        raise HTTPException(409, detail={"code": "INVALID_STATE", "message": str(exc)}) from exc
    return {"data": task}


@router.get("/api/v1/registration/attempts")
def list_reg_attempts(
    request: Request,
    task_id: str = Query(default="", max_length=64),
    status: str = Query(default="", max_length=32),
    limit: int = Query(default=200, ge=1, le=1000),
):
    allowed = security.allowed_profile_ids_for_auth(getattr(request.state, "auth", None))
    items = reg_orchestrator.list_attempts(
        task_id=task_id,
        status=status,
        limit=limit,
        allowed_profile_ids=allowed,
    )
    return {"data": {"items": items}}


@router.get("/api/v1/registration/takeovers")
def list_reg_takeovers(
    request: Request,
    status: str = Query(default="", max_length=32),
    limit: int = Query(default=100, ge=1, le=500),
):
    allowed = security.allowed_profile_ids_for_auth(getattr(request.state, "auth", None))
    items = reg_orchestrator.list_takeovers(
        status=status,
        limit=limit,
        allowed_profile_ids=allowed,
    )
    return {"data": {"items": items}}


@router.post("/api/v1/registration/takeovers/{takeover_id}/resume")
def resume_reg_takeover(takeover_id: str, payload: RegTakeoverResolveRequest | None = None):
    note = payload.note if payload is not None else ""
    try:
        item = reg_orchestrator.resolve_takeover(takeover_id, "resume", note=note)
    except KeyError as exc:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": str(exc)}) from exc
    except ValueError as exc:
        raise HTTPException(409, detail={"code": "INVALID_STATE", "message": str(exc)}) from exc
    return {"data": item}


@router.post("/api/v1/registration/takeovers/{takeover_id}/abandon")
def abandon_reg_takeover(takeover_id: str, payload: RegTakeoverResolveRequest | None = None):
    note = payload.note if payload is not None else ""
    try:
        item = reg_orchestrator.resolve_takeover(takeover_id, "abandon", note=note)
    except KeyError as exc:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": str(exc)}) from exc
    except ValueError as exc:
        raise HTTPException(409, detail={"code": "INVALID_STATE", "message": str(exc)}) from exc
    return {"data": item}


@router.get("/api/v1/registration/templates")
def list_reg_templates():
    items = reg_orchestrator.list_templates()
    return {"data": {"items": items}}


@router.post("/api/v1/registration/templates")
def upsert_reg_template(payload: RegTemplateUpsertRequest):
    try:
        item = reg_orchestrator.upsert_template(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_TEMPLATE", "message": str(exc)}) from exc
    return {"data": item}


@router.post("/api/v1/registration/templates/distill")
def distill_reg_template(payload: RegTemplateDistillRequest):
    if not payload.attempt_id and not payload.trace:
        raise HTTPException(422, detail={"code": "INVALID_DISTILL", "message": "必须提供 attempt_id 或 trace"})
    try:
        item = reg_templates.distill_sop_from_trace(
            attempt_id=payload.attempt_id,
            trace=payload.trace,
            key=payload.key,
            platform=payload.platform,
            vertical=payload.vertical,
            label=payload.label,
            start_url=payload.start_url,
            challenge_hints=payload.challenge_hints,
            success_hints=payload.success_hints,
        )
    except KeyError as exc:
        raise HTTPException(404, detail={"code": "NOT_FOUND", "message": str(exc)}) from exc
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_DISTILL", "message": str(exc)}) from exc
    return {"data": item}


@router.get("/api/v1/registration/attribution")
def get_reg_attribution(
    group_by: Literal["supplier", "subnet24", "asn", "platform", "template_key"] = Query(default="supplier"),
    platform: str = Query(default="", max_length=64),
    days: int | None = Query(default=None, ge=1, le=365),
    limit: int = Query(default=5000, ge=1, le=20000),
):
    try:
        report = reg_attribution.summarize_attribution(
            None,
            group_by=group_by,
            platform=platform or None,
            days=days,
            limit=limit,
        )
    except ValueError as exc:
        raise HTTPException(422, detail={"code": "INVALID_ATTRIBUTION_QUERY", "message": str(exc)}) from exc
    return {"data": report}


@router.get("/api/v1/registration/attribution/export.csv")
def export_reg_attribution_csv(
    group_by: Literal["supplier", "subnet24", "asn", "platform", "template_key"] = Query(default="supplier"),
    platform: str = Query(default="", max_length=64),
    days: int | None = Query(default=None, ge=1, le=365),
):
    csv_text = reg_attribution.export_attribution_csv(
        None,
        group_by=group_by,
        platform=platform or None,
        days=days,
    )
    return Response(
        content=csv_text,
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="reg-attribution-{group_by}.csv"',
            "Cache-Control": "private, no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/api/v1/registration/attribution-summary")
def get_reg_attribution_summary(
    platform: str = Query(default="", max_length=64),
    limit: int = Query(default=200, ge=1, le=1000),
):
    return {"data": reg_orchestrator.get_attribution_summary(platform=platform, limit=limit)}

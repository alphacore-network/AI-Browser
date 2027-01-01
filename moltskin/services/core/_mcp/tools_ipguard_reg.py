"""MCP tools for IPGuard deep proxy evaluation, 1-IP=1-Account ledger, and AI registration orchestration."""

from __future__ import annotations

from typing import Any, Literal

from .transport import (
    _RO,
    _WRITE,
    _WRITE_LOCAL,
    ToolError,
    _mcp_facade_attr,
    _request,
    mcp,
)


@mcp.tool(annotations=_WRITE)
def ipguard_check_proxy(
    proxy_id: str,
    mode: Literal["l1", "l2", "l3", "overview", "full", "public", "claude_api"] = "overview",
    force: bool = False,
    wait_seconds: int = 0,
) -> dict[str, Any]:
    """Submit an IPGuard deep evaluation run for a proxy (or inspect its latest projection if wait_seconds == 0)."""
    req = _mcp_facade_attr("_request", _request)
    if not str(proxy_id or "").strip():
        raise ToolError("proxy_id 不能为空")
    submitted = req(
        "POST",
        "/ipguard/runs",
        json={"proxy_ids": [proxy_id.strip()], "mode": mode, "force": force},
    )
    if wait_seconds > 0:
        import time

        deadline = time.monotonic() + min(int(wait_seconds), 60)
        runs = submitted.get("runs") or []
        run_id = runs[0].get("id") if runs and isinstance(runs[0], dict) else ""
        if run_id:
            while time.monotonic() < deadline:
                detail = req("GET", f"/ipguard/runs/{run_id}")
                if detail.get("status") in ("completed", "failed", "cancelled"):
                    return detail
                time.sleep(1.0)
    proj = req("GET", "/ipguard/projections")
    by_id = proj.get("by_proxy_id") if isinstance(proj, dict) else {}
    return {
        "submitted": submitted,
        "projection": (by_id or {}).get(proxy_id.strip()),
    }


@mcp.tool(annotations=_RO)
def ipguard_list_ledger(
    status: str = "",
    subnet24: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    """Inspect Global 1-Exit-IP = 1-Account ledger entries (`available|leased|quarantined|locked_permanent`) and /24 summary."""
    req = _mcp_facade_attr("_request", _request)
    params: dict[str, Any] = {"limit": max(1, min(int(limit or 200), 1000))}
    if status:
        params["status"] = status.strip().lower()
    if subnet24:
        params["subnet24"] = subnet24.strip()
    ledger = req("GET", "/ipguard/ledger", params=params)
    subnets = req("GET", "/ipguard/subnets")
    return {
        "ledger": ledger,
        "subnets": subnets,
    }


@mcp.tool(annotations=_WRITE_LOCAL)
def reg_import_resources(
    resource_type: Literal["emails", "phones", "personas"],
    lines: str = "",
    items: list[dict[str, Any]] | None = None,
    country_code: str = "US",
    count: int = 1,
    default_provider: str = "imap",
    default_imap_host: str = "",
    default_imap_port: int = 993,
    default_provider_type: str = "webhook",
    default_provider_ref: str = "",
) -> dict[str, Any]:
    """Batch import registration emails/phones or generate geo-consistent personas."""
    req = _mcp_facade_attr("_request", _request)
    rtype = str(resource_type or "").strip().lower()
    if rtype == "emails":
        payload: dict[str, Any] = {
            "default_provider": default_provider or "imap",
            "default_imap_host": default_imap_host,
            "default_imap_port": int(default_imap_port or 993),
        }
        if lines:
            payload["lines"] = lines
        if items:
            payload["items"] = items
        return req("POST", "/registration/emails", json=payload)
    if rtype == "phones":
        payload = {
            "default_country_code": country_code,
            "default_provider_type": default_provider_type or "webhook",
            "default_provider_ref": default_provider_ref,
        }
        if lines:
            payload["lines"] = lines
        if items:
            payload["items"] = items
        return req("POST", "/registration/phones", json=payload)
    if rtype == "personas":
        return req(
            "POST",
            "/registration/personas/generate",
            json={"country_code": country_code or "US", "count": max(1, min(int(count or 1), 100))},
        )
    raise ToolError(f"不支持的资源类型：{resource_type}")


@mcp.tool(annotations=_WRITE)
def reg_create_task(
    platform: str,
    template_key: str = "generic_custom",
    name: str = "",
    target_count: int = 1,
    max_concurrency: int = 2,
    auto_retry_clean_ip: bool = True,
    takeover_timeout_sec: int = 300,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create and launch a multi-window AI registration batch task using an SOP template and clean IP gate."""
    req = _mcp_facade_attr("_request", _request)
    return req(
        "POST",
        "/registration/tasks",
        json={
            "name": name or f"Reg-{platform}",
            "platform": platform,
            "template_key": template_key,
            "target_count": target_count,
            "max_concurrency": max_concurrency,
            "auto_retry_clean_ip": auto_retry_clean_ip,
            "takeover_timeout_sec": takeover_timeout_sec,
            "options": options or {},
        },
    )


@mcp.tool(annotations=_RO)
def reg_task_status(
    task_id: str = "",
    takeover_status: str = "pending",
) -> dict[str, Any]:
    """Poll registration task progress, attempts, and pending human takeover queue."""
    req = _mcp_facade_attr("_request", _request)
    takeovers = req("GET", "/registration/takeovers", params={"status": takeover_status} if takeover_status else {})
    if task_id:
        detail = req("GET", f"/registration/tasks/{task_id.strip()}")
        return {"task": detail, "takeovers": takeovers}
    tasks = req("GET", "/registration/tasks")
    return {"tasks": tasks, "takeovers": takeovers}


@mcp.tool(annotations=_WRITE)
def reg_resolve_takeover(
    takeover_id: str,
    action: Literal["resume", "abandon"],
    note: str = "",
) -> dict[str, Any]:
    """Resolve a paused human takeover item (`resume` back to AI SOP or `abandon` to quarantine IP and optionally retry)."""
    req = _mcp_facade_attr("_request", _request)
    act = str(action or "").strip().lower()
    if act not in ("resume", "abandon"):
        raise ToolError("action 必须为 resume 或 abandon")
    return req(
        "POST",
        f"/registration/takeovers/{takeover_id.strip()}/{act}",
        json={"note": note},
    )


@mcp.tool(annotations=_RO)
def reg_attribution_report(
    platform: str = "",
    group_by: Literal["supplier", "subnet24", "asn", "platform", "template_key"] = "supplier",
    days: int = 0,
    limit: int = 200,
) -> dict[str, Any]:
    """Query registration attribution breakdown by supplier, /24 subnet, ASN, platform, and attribution code."""
    req = _mcp_facade_attr("_request", _request)
    params: dict[str, Any] = {
        "group_by": group_by or "supplier",
        "limit": max(1, min(int(limit or 200), 20000)),
    }
    if platform:
        params["platform"] = platform.strip().lower()
    if days and int(days) > 0:
        params["days"] = int(days)
    return req("GET", "/registration/attribution", params=params)

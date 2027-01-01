"""Typed HTTP client for the Go IPGuard-Core Sidecar (``cmd/ipguard-engine``)."""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import quote, urlsplit

import httpx

_SENSITIVE_URL_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@\s]+)@")
_BEARER_RE = re.compile(r"Bearer\s+\S+", re.IGNORECASE)


def redact_error_text(text: str | None) -> str:
    """Strip any embedded credentials or bearer tokens from exception/log messages."""
    clean = str(text or "").strip()
    clean = _SENSITIVE_URL_RE.sub(r"\1[REDACTED]@", clean)
    clean = _BEARER_RE.sub("Bearer [REDACTED]", clean)
    return clean


def validate_ipguard_base_url(raw_url: str) -> str:
    """Validate an IPGuard sidecar/remote base URL (HTTPS or loopback HTTP only)."""
    clean = str(raw_url or "").strip().rstrip("/")
    if not clean:
        return ""
    if len(clean) > 512 or any(ch.isspace() for ch in clean):
        raise ValueError("IPGuard 服务地址格式无效")
    parsed = urlsplit(clean)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError("IPGuard 服务地址必须以 http:// 或 https:// 开头")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("IPGuard 服务地址不能包含内嵌凭据、查询参数或锚点")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("IPGuard 服务地址缺少主机名")
    if scheme == "http":
        is_loopback = host in ("localhost", "127.0.0.1", "::1")
        if not is_loopback:
            try:
                is_loopback = ipaddress.ip_address(host).is_loopback
            except ValueError:
                is_loopback = False
        if not is_loopback:
            raise ValueError("非本机回环地址必须使用 https:// 协议")
    return clean


class IPGuardClientError(RuntimeError):
    """Structured error raised when communicating with the Go IPGuard engine."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 502,
        code: str = "IPGUARD_ERROR",
        detail: Any = None,
    ) -> None:
        safe_msg = redact_error_text(message)
        super().__init__(safe_msg)
        self.status_code = int(status_code)
        self.code = str(code or "IPGUARD_ERROR")
        self.message = safe_msg
        self.detail = detail


class IPGuardClient:
    """Synchronous typed HTTP JSON client for Go ``ipguard-engine``."""

    def __init__(self, base_url: str, token: str = "", *, timeout: float = 15.0) -> None:
        self.base_url = validate_ipguard_base_url(base_url)
        if not self.base_url:
            raise ValueError("IPGuard base_url 不能为空")
        self._token = str(token or "").strip()
        self._timeout = float(timeout)

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        return headers

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        timeout: float | None = None,
        unwrap_data: bool = True,
    ) -> Any:
        url = f"{self.base_url}{path}"
        req_timeout = timeout if timeout is not None else self._timeout
        try:
            with httpx.Client(
                timeout=req_timeout,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                resp = client.request(
                    method,
                    url,
                    headers=self._headers(),
                    params={k: v for k, v in (params or {}).items() if v is not None and v != ""},
                    json=json_body,
                )
        except httpx.TimeoutException as exc:
            raise IPGuardClientError(
                f"连接 IPGuard 引擎超时：{type(exc).__name__}",
                status_code=504,
                code="IPGUARD_TIMEOUT",
            ) from exc
        except httpx.HTTPError as exc:
            raise IPGuardClientError(
                f"无法连接 IPGuard 引擎：{redact_error_text(str(exc))}",
                status_code=503,
                code="IPGUARD_UNREACHABLE",
            ) from exc

        if resp.status_code >= 400:
            err_msg = f"HTTP {resp.status_code}"
            err_detail: Any = None
            try:
                payload = resp.json()
                if isinstance(payload, dict):
                    err_msg = str(payload.get("error") or err_msg)
                    err_detail = payload.get("skipped") or payload.get("data")
            except ValueError:
                pass
            code = (
                "IPGUARD_CONFLICT"
                if resp.status_code == 409
                else ("IPGUARD_UNAUTHORIZED" if resp.status_code == 401 else "IPGUARD_HTTP_ERROR")
            )
            raise IPGuardClientError(
                err_msg,
                status_code=resp.status_code,
                code=code,
                detail=err_detail,
            )

        try:
            data = resp.json()
        except ValueError as exc:
            raise IPGuardClientError(
                "IPGuard 返回无效 JSON 响应",
                status_code=502,
                code="IPGUARD_INVALID_JSON",
            ) from exc

        if unwrap_data and isinstance(data, dict) and "data" in data:
            return data["data"]
        return data

    def health(self, *, timeout: float = 3.0) -> dict[str, Any]:
        out = self._request_json("GET", "/health", timeout=timeout, unwrap_data=False)
        return out if isinstance(out, dict) else {"status": "unknown"}

    def info(self) -> dict[str, Any]:
        out = self._request_json("GET", "/api/v1/ip-inventory/info")
        return out if isinstance(out, dict) else {}

    def import_items(
        self,
        items: list[dict[str, Any]],
        *,
        mode: str = "overview",
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"items": items}
        if mode:
            body["mode"] = mode
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
        out = self._request_json("POST", "/api/v1/ip-inventory/import", json_body=body, timeout=30.0)
        return out if isinstance(out, dict) else {}

    def create_runs(
        self,
        addresses: list[str],
        *,
        mode: str = "overview",
        force: bool = False,
        business_line: str = "",
        idempotency_key: str = "",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "addresses": addresses,
            "mode": mode,
            "force": bool(force),
            "idempotency_key": idempotency_key,
        }
        if business_line:
            body["business_line"] = business_line
        out = self._request_json("POST", "/api/v1/ip-inventory/runs", json_body=body, timeout=30.0)
        return out if isinstance(out, dict) else {}

    def list_candidates(
        self,
        *,
        limit: int = 5000,
        offset: int = 0,
        batch: str = "",
        supplier: str = "",
        subnet: str = "",
    ) -> list[dict[str, Any]]:
        out = self._request_json(
            "GET",
            "/api/v1/ip-inventory/candidates",
            params={
                "limit": limit,
                "offset": offset,
                "batch": batch,
                "supplier": supplier,
                "subnet": subnet,
            },
        )
        return out if isinstance(out, list) else []

    def list_runs(self, *, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        out = self._request_json(
            "GET",
            "/api/v1/ip-inventory/runs",
            params={"limit": limit, "offset": offset},
        )
        return out if isinstance(out, dict) else {"runs": [], "total": 0, "counts": {}}

    def get_run(self, run_id: str) -> dict[str, Any]:
        out = self._request_json("GET", f"/api/v1/ip-inventory/runs/{quote(run_id, safe='')}")
        return out if isinstance(out, dict) else {}

    def cancel_run(self, run_id: str) -> dict[str, Any]:
        out = self._request_json("POST", f"/api/v1/ip-inventory/runs/{quote(run_id, safe='')}/cancel")
        return out if isinstance(out, dict) else {}

    def decide_run(self, run_id: str, decision: str, note: str = "") -> dict[str, Any]:
        out = self._request_json(
            "POST",
            f"/api/v1/ip-inventory/runs/{quote(run_id, safe='')}/decision",
            json_body={"decision": decision, "note": note},
        )
        return out if isinstance(out, dict) else {}

    def get_batch(self, batch_id: str) -> dict[str, Any]:
        out = self._request_json("GET", f"/api/v1/ip-inventory/batches/{quote(batch_id, safe='')}")
        return out if isinstance(out, dict) else {}

    def get_artifact(self, run_id: str, name: str) -> tuple[bytes, str]:
        url = (
            f"{self.base_url}/api/v1/ip-inventory/runs/"
            f"{quote(run_id, safe='')}/artifacts/{quote(name, safe='')}"
        )
        try:
            with httpx.Client(
                timeout=15.0,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                resp = client.get(url, headers=self._headers())
        except httpx.TimeoutException as exc:
            raise IPGuardClientError("读取 IPGuard 截图超时", status_code=504, code="IPGUARD_TIMEOUT") from exc
        except httpx.HTTPError as exc:
            raise IPGuardClientError(
                f"无法读取 IPGuard 截图：{redact_error_text(str(exc))}",
                status_code=503,
                code="IPGUARD_UNREACHABLE",
            ) from exc

        if resp.status_code >= 400:
            raise IPGuardClientError(
                f"读取 IPGuard 截图失败（HTTP {resp.status_code}）",
                status_code=resp.status_code,
                code="IPGUARD_ARTIFACT_ERROR",
            )
        return resp.content, str(resp.headers.get("etag") or "")

    def submit_test(self, proxy_url: str, *, mode: str = "full", force: bool = False) -> dict[str, Any]:
        out = self._request_json(
            "POST",
            "/api/v1/ip-tests",
            json_body={"proxy": proxy_url, "mode": mode, "force": bool(force)},
        )
        return out if isinstance(out, dict) else {}

    def get_test(self, task_id: str) -> dict[str, Any]:
        out = self._request_json("GET", f"/api/v1/ip-tests/{quote(task_id, safe='')}")
        return out if isinstance(out, dict) else {}

    def list_tests(self, *, address: str = "", limit: int = 50, offset: int = 0) -> dict[str, Any]:
        out = self._request_json(
            "GET",
            "/api/v1/ip-tests",
            params={"address": address, "limit": limit, "offset": offset},
        )
        return out if isinstance(out, dict) else {"runs": [], "total": 0}

"""Lifecycle manager and projection bridge for the Go IPGuard Sidecar (``ipguard-engine``)."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
from typing import Any

from . import config, db, proxy_bridge, secret_store, security
from .ipguard_client import IPGuardClient, IPGuardClientError, redact_error_text, validate_ipguard_base_url

_log = logging.getLogger(__name__)

VALID_IPGUARD_MODES = ("sidecar", "remote", "disabled")

_INTEL_ENV_MAP: dict[str, str] = {
    "ip_api_pro_key": "IPGUARD_IP_API_PRO_KEY",
    "ipapi_is_key": "IPGUARD_IPAPI_IS_KEY",
    "proxycheck_key": "IPGUARD_PROXYCHECK_KEY",
    "iprisk_key": "IPGUARD_IPRISK_KEY",
    "abuseipdb_key": "IPGUARD_ABUSEIPDB_KEY",
    "ipinfo_token": "IPGUARD_IPINFO_TOKEN",
    "ip2location_key": "IPGUARD_IP2LOCATION_KEY",
    "ipqs_key": "IPGUARD_IPQS_KEY",
    "greynoise_key": "IPGUARD_GREYNOISE_KEY",
    "ipregistry_key": "IPGUARD_IPREGISTRY_KEY",
    "ipdata_key": "IPGUARD_IPDATA_KEY",
    "scamalytics_key": "IPGUARD_SCAMALYTICS_KEY",
    "scamalytics_user": "IPGUARD_SCAMALYTICS_USER",
}
VALID_INTEL_KEY_NAMES = frozenset(_INTEL_ENV_MAP)

_READY_RE = re.compile(r"^IPGUARD_READY\s+listen=(\S+)")
_SECRET_FIELDS = (
    "ipguard_internal_token",
    "ipguard_worker_token",
    "ipguard_encryption_key",
    "ipguard_fingerprint_key",
)


def _exe_name() -> str:
    return "ipguard-engine.exe" if sys.platform == "win32" else "ipguard-engine"


def find_sidecar_binary() -> Path | None:
    """Locate the compiled ``ipguard-engine`` binary without ever building at runtime."""
    env_bin = os.environ.get("IPGUARD_BINARY", "").strip()
    if env_bin:
        cand = Path(env_bin).expanduser()
        if cand.is_file():
            return cand

    exe = _exe_name()
    candidates = [
        config.ROOT / "ipguard" / "bin" / exe,
        config.ROOT / "bin" / exe,
        Path(sys.executable).resolve().parent / exe,
    ]
    meipass = getattr(sys, "_MEIPASS", "")
    if meipass:
        candidates.append(Path(meipass) / exe)
    for cand in candidates:
        try:
            if cand.is_file():
                return cand
        except OSError:
            continue
    found = shutil.which(exe)
    return Path(found) if found else None


def _load_or_create_internal_secrets() -> dict[str, str]:
    """Ensure the 4 internal 64-char hex sidecar secrets exist encrypted inside ``moltskin.db``."""
    raw = db.get_setting("ipguard_secrets_enc", None)
    secrets_map: dict[str, str] = {}
    dirty = False

    if isinstance(raw, str) and raw.strip():
        try:
            decrypted = secret_store.decrypt(raw)
            parsed = json.loads(decrypted) if decrypted else {}
            if isinstance(parsed, dict):
                raw = parsed
                dirty = True
        except (ValueError, TypeError, json.JSONDecodeError):
            raw = {}

    if isinstance(raw, dict):
        for field in _SECRET_FIELDS:
            enc_val = str(raw.get(field) or "").strip()
            if enc_val:
                try:
                    plain = (secret_store.decrypt(enc_val) or "").strip()
                    if len(plain) >= 32:
                        secrets_map[field] = plain
                        continue
                except ValueError:
                    pass
            dirty = True
    else:
        dirty = True

    for field in _SECRET_FIELDS:
        if field not in secrets_map:
            secrets_map[field] = secrets.token_hex(32)
            dirty = True

    if dirty:
        encrypted_blob = {k: secret_store.encrypt(v) or "" for k, v in secrets_map.items()}
        db.set_setting("ipguard_secrets_enc", encrypted_blob)

    return secrets_map


def _decrypt_intel_keys() -> dict[str, str]:
    raw = db.get_setting("ipguard_intel_keys_enc", {})
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for k, enc_val in raw.items():
        if k not in VALID_INTEL_KEY_NAMES or not enc_val:
            continue
        try:
            plain = (secret_store.decrypt(str(enc_val)) or "").strip()
            if plain:
                out[k] = plain
        except ValueError:
            continue
    return out


def get_ipguard_config_masked() -> dict[str, Any]:
    """Return IPGuard configuration with all tokens/keys strictly masked as ``has_*`` booleans."""
    settings = db.get_settings({
        "ipguard_mode": "sidecar",
        "ipguard_remote_url": "",
        "ipguard_remote_token_enc": "",
        "ipguard_intel_keys_enc": {},
    })
    mode = str(settings.get("ipguard_mode") or "sidecar").strip().lower()
    if mode not in VALID_IPGUARD_MODES:
        mode = "sidecar"
    remote_url = str(settings.get("ipguard_remote_url") or "").strip()
    has_remote_token = bool(str(settings.get("ipguard_remote_token_enc") or "").strip())
    raw_intel = settings.get("ipguard_intel_keys_enc")
    intel_flags: dict[str, bool] = {}
    for k in sorted(VALID_INTEL_KEY_NAMES):
        intel_flags[f"has_{k}"] = bool(isinstance(raw_intel, dict) and str(raw_intel.get(k) or "").strip())
    return {
        "mode": mode,
        "remote_url": remote_url,
        "has_remote_token": has_remote_token,
        "intel_keys": intel_flags,
    }


def save_ipguard_config(
    *,
    mode: str | None = None,
    remote_url: str | None = None,
    remote_token: str | None = None,
    clear_remote_token: bool = False,
    intel_keys: dict[str, str | None] | None = None,
) -> dict[str, Any]:
    """Validate and persist IPGuard sidecar/remote configuration with encrypted secrets."""
    current = db.get_settings({
        "ipguard_mode": "sidecar",
        "ipguard_remote_url": "",
        "ipguard_remote_token_enc": "",
        "ipguard_intel_keys_enc": {},
    })
    next_mode = str(current.get("ipguard_mode") or "sidecar").strip().lower()
    if mode is not None:
        clean_mode = str(mode).strip().lower()
        if clean_mode not in VALID_IPGUARD_MODES:
            raise ValueError("ipguard_mode 必须是 sidecar、remote 或 disabled")
        next_mode = clean_mode

    next_url = str(current.get("ipguard_remote_url") or "").strip()
    if remote_url is not None:
        next_url = validate_ipguard_base_url(remote_url)

    if next_mode == "remote" and not next_url:
        raise ValueError("remote 模式必须填写有效的 remote_url（https:// 或本机回环地址）")

    next_token_enc = str(current.get("ipguard_remote_token_enc") or "")
    if clear_remote_token:
        next_token_enc = ""
    elif remote_token is not None:
        clean_tok = str(remote_token).strip()
        if clean_tok:
            next_token_enc = secret_store.encrypt(clean_tok) or ""

    raw_intel = current.get("ipguard_intel_keys_enc")
    next_intel: dict[str, str] = dict(raw_intel) if isinstance(raw_intel, dict) else {}
    if intel_keys is not None:
        for k, v in intel_keys.items():
            if k not in VALID_INTEL_KEY_NAMES:
                raise ValueError(f"不支持的第三方情报密钥字段：{k}")
            if v is None:
                continue
            clean_v = str(v).strip()
            if not clean_v:
                next_intel.pop(k, None)
            else:
                next_intel[k] = secret_store.encrypt(clean_v) or ""

    db.set_setting("ipguard_mode", next_mode)
    db.set_setting("ipguard_remote_url", next_url)
    db.set_setting("ipguard_remote_token_enc", next_token_enc)
    db.set_setting("ipguard_intel_keys_enc", next_intel)
    return get_ipguard_config_masked()


def compute_subnet24(ip_str: str | None) -> str:
    raw = str(ip_str or "").strip()
    if not raw:
        return ""
    try:
        addr = ipaddress.IPv4Address(raw)
    except ValueError:
        return ""
    octets = str(addr).split(".")
    return f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"


def _extract_dimensions_dict(run: dict[str, Any]) -> dict[str, Any]:
    res = run.get("result")
    if not isinstance(res, dict):
        return {}
    ass = res.get("assessment")
    if not isinstance(ass, dict):
        return {}
    dims = ass.get("dimensions")
    if not isinstance(dims, list):
        return {}
    out: dict[str, Any] = {}
    for d in dims:
        if not isinstance(d, dict):
            continue
        name = str(d.get("name") or "").strip()
        if not name:
            continue
        out[name] = {
            "weight": d.get("weight", 0),
            "earned": d.get("earned", 0),
            "deducted": d.get("deducted", 0),
            "state": d.get("state", "review"),
            "reasons": d.get("reasons") or [],
        }
    return out


def _extract_platform_checks(run: dict[str, Any]) -> dict[str, str]:
    res = run.get("result")
    if not isinstance(res, dict):
        return {}
    attrs = res.get("attributes")
    if not isinstance(attrs, dict):
        return {}
    out: dict[str, str] = {}
    pc = attrs.get("platform_checks")
    if isinstance(pc, dict):
        for k, v in pc.items():
            if v:
                out[str(k)] = str(v)
    status_fields = (
        ("claude_web", "claude_web_status"),
        ("chatgpt_web", "chatgpt_web_status"),
        ("openai_api", "openai_status"),
        ("claude_region", "claude_region"),
        ("reddit", "reddit_status"),
        ("netflix", "netflix_status"),
        ("youtube", "youtube_status"),
        ("scholar", "scholar_status"),
        ("perplexity", "perplexity_status"),
        ("tiktok", "tiktok_status"),
        ("amazon", "amazon_status"),
        ("gemini", "gemini_status"),
        ("github", "github_status"),
        ("x", "x_status"),
        ("instagram", "instagram_status"),
        ("ipinfo_cv", "ipinfo_cv_status"),
        ("cleanip", "cleanip_status"),
        ("etsy", "etsy_status"),
        ("apple", "apple_status"),
        ("walmart", "walmart_status"),
        ("paypal", "paypal_status"),
        ("shopify", "shopify_status"),
    )
    for key, attr_key in status_fields:
        val = attrs.get(attr_key)
        if val and key not in out:
            out[key] = str(val)
    return out


def _tier_verdict_updates(run: dict[str, Any], verdict: str) -> dict[str, str]:
    profile = str(run.get("profile") or "").strip()
    tier = str(run.get("tier") or "").strip().upper()
    res = run.get("result") if isinstance(run.get("result"), dict) else {}
    updates: dict[str, str] = {}
    if tier == "L1" or profile == "tier-l1-heartbeat-v1":
        updates["ipguard_l1_status"] = verdict
    elif tier == "L2" or profile == "tier-l2-subnet-v1":
        updates["ipguard_l2_status"] = verdict
    elif tier == "L3" or profile == "tier-l3-reputation-v1":
        updates["ipguard_l3_status"] = verdict
    elif tier == "OVERVIEW" or profile == "tier-overview-v1":
        updates["ipguard_l2_status"] = verdict
        updates["ipguard_l3_status"] = verdict
    elif profile == "claude-subscription-v8":
        updates["ipguard_l1_status"] = verdict
        updates["ipguard_l2_status"] = verdict
        updates["ipguard_l3_status"] = verdict
    elif profile == "public-reputation-v1":
        updates["ipguard_l3_status"] = verdict
    if isinstance(res, dict) and res.get("tier") == "overview" and verdict:
        updates.setdefault("ipguard_l2_status", verdict)
        updates.setdefault("ipguard_l3_status", verdict)
    return updates


def project_run_to_proxies(
    run: dict[str, Any],
    *,
    proxy_id: str | None = None,
    mode_tag: str | None = None,
) -> int:
    """Project a Go IPGuard ``Run`` summary/detail into ``moltskin.db`` ``proxies`` rows."""
    run_id = str(run.get("id") or "").strip()
    address = str(run.get("address") or "").strip()
    if not run_id:
        return 0

    cand = run.get("candidate") if isinstance(run.get("candidate"), dict) else {}
    target_proxy_id = str(proxy_id or cand.get("external_id") or "").strip()

    status = str(run.get("status") or "").strip().lower()
    raw_verdict = str(run.get("verdict") or "").strip().lower()
    verdict = "pending" if status in ("queued", "running") else (raw_verdict or "review")

    res = run.get("result") if isinstance(run.get("result"), dict) else {}
    ass = res.get("assessment") if isinstance(res.get("assessment"), dict) else {}
    attrs = res.get("attributes") if isinstance(res.get("attributes"), dict) else {}
    net = res.get("network") if isinstance(res.get("network"), dict) else {}

    score_val = ass.get("score")
    score_float = float(score_val) if isinstance(score_val, (int, float)) else None
    dims = _extract_dimensions_dict(run)
    pchecks = _extract_platform_checks(run)
    artifacts = run.get("artifacts") if isinstance(run.get("artifacts"), list) else []
    asn = int(attrs.get("asn") or 0) if attrs else 0
    asn_org = str(attrs.get("asn_org") or "").strip() if attrs else ""
    subnet24 = compute_subnet24(address)
    eff_mode_tag = mode_tag or ("bridged_relay" if cand.get("bridged_relay") else "")
    checked_at = str(run.get("finished_at") or run.get("created_at") or db.now())
    now_iso = db.now()

    with db.session() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows: list[Any] = []
        if target_proxy_id:
            row = conn.execute("SELECT * FROM proxies WHERE id=?", (target_proxy_id,)).fetchone()
            if row is not None:
                rows = [row]
        if not rows:
            rows = conn.execute("SELECT * FROM proxies WHERE ipguard_run_id=?", (run_id,)).fetchall()
        if not rows and address:
            rows = conn.execute("SELECT * FROM proxies WHERE exit_ip=?", (address,)).fetchall()
        if not rows:
            return 0

        updated = 0
        for row in rows:
            updates: dict[str, Any] = {
                "ipguard_run_id": run_id,
                "ipguard_verdict": verdict,
                "ipguard_checked_at": checked_at,
                "updated_at": now_iso,
            }
            if address:
                updates["exit_ip"] = address
            if subnet24:
                updates["ipguard_subnet24"] = subnet24
            if asn > 0:
                updates["ipguard_asn"] = asn
            if eff_mode_tag in ("direct", "bridged_relay"):
                updates["ipguard_mode_tag"] = eff_mode_tag
            if score_float is not None:
                updates["ipguard_score"] = round(score_float, 2)
                updates["purity_score"] = max(0, min(100, int(round(score_float))))
            if dims:
                updates["ipguard_dimensions_json"] = json.dumps(dims, ensure_ascii=False)
            if pchecks:
                updates["ipguard_platform_checks_json"] = json.dumps(pchecks, ensure_ascii=False)
            if artifacts:
                updates["ipguard_artifacts_json"] = json.dumps(
                    [str(a) for a in artifacts if a], ensure_ascii=False
                )
            if status == "completed":
                updates.update(_tier_verdict_updates(run, verdict))
                if isinstance(net.get("rtt_ms"), (int, float)) and net["rtt_ms"] >= 0:
                    updates["latency_ms"] = int(net["rtt_ms"])
                if asn_org:
                    updates["isp_org"] = asn_org
                if verdict == "pass":
                    updates["status"] = "ok"
                elif verdict == "review" and (row["status"] in (None, "", "unchecked")):
                    updates["status"] = "slow"
                updates["last_checked_at"] = checked_at

            set_sql = ", ".join(f"{k}=?" for k in updates)
            conn.execute(f"UPDATE proxies SET {set_sql} WHERE id=?", (*updates.values(), row["id"]))
            updated += 1
        return updated


@dataclass
class SidecarStatusSnapshot:
    mode: str
    running: bool
    healthy: bool
    base_url: str
    pid: int | None
    binary_path: str
    binary_available: bool
    last_error: str
    info: dict[str, Any]


class IPGuardSidecarManager:
    """Process supervisor and projection sync loop for ``cmd/ipguard-engine``."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._proc: subprocess.Popen[str] | None = None
        self._reader_thread: threading.Thread | None = None
        self._sync_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._log_tail: deque[str] = deque(maxlen=100)
        self._mode: str = "sidecar"
        self._base_url: str = ""
        self._admin_token: str = ""
        self._binary_path: str = ""
        self._last_error: str = ""
        self._hydrated_runs: dict[str, str] = {}

    def sidecar_pid(self) -> int | None:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return int(self._proc.pid)
            return None

    def get_client(self) -> IPGuardClient | None:
        with self._lock:
            if self._mode == "disabled" or not self._base_url:
                return None
            return IPGuardClient(self._base_url, self._admin_token)

    def _drain_output(self, proc: subprocess.Popen[str], ready_event: threading.Event, ready_box: dict[str, str]) -> None:
        stream = proc.stdout
        if stream is None:
            return
        try:
            for line in iter(stream.readline, ""):
                clean = redact_error_text(line.rstrip("\r\n"))
                if clean:
                    self._log_tail.append(clean)
                m = _READY_RE.match(clean)
                if m and not ready_event.is_set():
                    ready_box["listen"] = m.group(1)
                    ready_event.set()
        except Exception:  # noqa: BLE001
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def _build_sidecar_env(self, secrets_map: dict[str, str]) -> dict[str, str]:
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("IPGUARD_")
        }
        env["IPGUARD_ADMIN_TOKEN"] = secrets_map["ipguard_internal_token"]
        env["IPGUARD_WORKER_TOKEN"] = secrets_map["ipguard_worker_token"]
        env["IPGUARD_ENCRYPTION_KEY"] = secrets_map["ipguard_encryption_key"]
        env["IPGUARD_FINGERPRINT_KEY"] = secrets_map["ipguard_fingerprint_key"]
        env["IPGUARD_ALLOW_MANAGED_LOOPBACK"] = "true"
        env["IPGUARD_DB_PATH"] = str(config.DATA_DIR / "ipguard.db")
        env["IPGUARD_PYTHON"] = sys.executable

        helper_path = (Path(__file__).resolve().parent / "ipguard_probe_runner.py").resolve()
        if helper_path.is_file():
            env["IPGUARD_BROWSER_HELPER"] = str(helper_path)

        env["MOLTSKIN_PORT"] = str(int(os.environ.get("MOLTSKIN_PORT") or config.PORT))
        env["MOLTSKIN_DATA_DIR"] = str(config.DATA_DIR)
        if os.environ.get("MOLTSKIN_KEY_BACKEND"):
            env["MOLTSKIN_KEY_BACKEND"] = os.environ["MOLTSKIN_KEY_BACKEND"]
        if os.environ.get("MOLTSKIN_CHROMIUM_BINARY"):
            env["MOLTSKIN_CHROMIUM_BINARY"] = os.environ["MOLTSKIN_CHROMIUM_BINARY"]
        repo_root = str(Path(__file__).resolve().parents[3])
        prev_pp = env.get("PYTHONPATH", "").strip()
        if repo_root not in prev_pp.split(os.pathsep):
            env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{prev_pp}" if prev_pp else repo_root
        try:
            minted = security.mint_or_rotate_agent_mcp_token("ipguard-probe", scopes=["browser-control"])
            if minted.get("token"):
                env["MOLTSKIN_INTERNAL_TOKEN"] = str(minted["token"])
        except Exception:  # noqa: BLE001
            pass

        for key_name, plain_val in _decrypt_intel_keys().items():
            env_name = _INTEL_ENV_MAP.get(key_name)
            if env_name and plain_val:
                env[env_name] = plain_val
        return env

    def _start_sync_loop_locked(self) -> None:
        if self._sync_thread is not None and self._sync_thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.wait(5.0):
                try:
                    self.sync_projections_once()
                except Exception:  # noqa: BLE001
                    pass

        self._sync_thread = threading.Thread(
            target=_loop,
            name="ipguard-projection-sync",
            daemon=True,
        )
        self._sync_thread.start()

    def start(self, *, start_sync_loop: bool = True) -> dict[str, Any]:
        with self._lock:
            self._stop_process_locked()
            self._last_error = ""
            self._hydrated_runs.clear()

            mode = str(db.get_setting("ipguard_mode", "sidecar") or "sidecar").strip().lower()
            if mode not in VALID_IPGUARD_MODES:
                mode = "sidecar"
            self._mode = mode

            if mode == "disabled":
                self._base_url = ""
                self._admin_token = ""
                return self.status()

            if mode == "remote":
                raw_url = str(db.get_setting("ipguard_remote_url", "") or "").strip()
                raw_tok_enc = str(db.get_setting("ipguard_remote_token_enc", "") or "").strip()
                try:
                    self._base_url = validate_ipguard_base_url(raw_url)
                    self._admin_token = (secret_store.decrypt(raw_tok_enc) or "").strip() if raw_tok_enc else ""
                    if not self._base_url:
                        raise ValueError("remote 模式未配置有效的 ipguard_remote_url")
                except ValueError as exc:
                    self._base_url = ""
                    self._admin_token = ""
                    self._last_error = redact_error_text(str(exc))
                    return self.status()
                if start_sync_loop:
                    self._start_sync_loop_locked()
                return self.status()

            binary = find_sidecar_binary()
            self._binary_path = str(binary) if binary else ""
            if binary is None:
                self._base_url = ""
                self._admin_token = ""
                self._last_error = "未找到 ipguard-engine 二进制文件，IPGuard 深度评估暂不可用"
                return self.status()

            secrets_map = _load_or_create_internal_secrets()
            env = self._build_sidecar_env(secrets_map)
            db_path = config.DATA_DIR / "ipguard.db"
            cmd = [
                str(binary),
                "-mode=both",
                "-listen=127.0.0.1:0",
                f"-db={db_path}",
            ]
            ready_event = threading.Event()
            ready_box: dict[str, str] = {}
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    env=env,
                    cwd=str(config.DATA_DIR),
                )
            except OSError as exc:
                self._base_url = ""
                self._admin_token = ""
                self._last_error = f"启动 ipguard-engine 失败：{redact_error_text(str(exc))}"
                return self.status()

            self._proc = proc
            self._reader_thread = threading.Thread(
                target=self._drain_output,
                args=(proc, ready_event, ready_box),
                name="ipguard-stdout-reader",
                daemon=True,
            )
            self._reader_thread.start()

            deadline = time.monotonic() + 10.0
            while time.monotonic() < deadline:
                if ready_event.wait(timeout=0.1):
                    break
                if proc.poll() is not None:
                    break

            listen_addr = ready_box.get("listen", "")
            if not listen_addr or proc.poll() is not None:
                tail = " | ".join(list(self._log_tail)[-5:])
                self._last_error = f"ipguard-engine 未就绪（code={proc.poll()}）：{tail}"
                self._stop_process_locked()
                return self.status()

            self._base_url = f"http://{listen_addr}"
            self._admin_token = secrets_map["ipguard_internal_token"]
            if start_sync_loop:
                self._start_sync_loop_locked()
            return self.status()

    def _stop_process_locked(self) -> None:
        self._stop_event.set()
        proc = self._proc
        self._proc = None
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:  # noqa: BLE001
                        pass
                except Exception:  # noqa: BLE001
                    pass
        self._base_url = ""
        self._admin_token = ""

    def stop(self) -> None:
        with self._lock:
            self._stop_process_locked()
            sync_t = self._sync_thread
            self._sync_thread = None
            reader_t = self._reader_thread
            self._reader_thread = None
        proxy_bridge.close_all_managed_relays()
        if sync_t is not None and sync_t.is_alive() and sync_t is not threading.current_thread():
            sync_t.join(timeout=2.0)
        if reader_t is not None and reader_t.is_alive() and reader_t is not threading.current_thread():
            reader_t.join(timeout=2.0)

    def restart(self, *, start_sync_loop: bool = True) -> dict[str, Any]:
        self.stop()
        return self.start(start_sync_loop=start_sync_loop)

    def sync_projections_once(self, *, limit: int = 50) -> int:
        client = self.get_client()
        if client is None:
            return 0
        try:
            page = client.list_runs(limit=limit, offset=0)
        except IPGuardClientError:
            return 0
        runs = page.get("runs") if isinstance(page, dict) else None
        if not isinstance(runs, list):
            return 0

        synced = 0
        for run in runs:
            if not isinstance(run, dict):
                continue
            rid = str(run.get("id") or "").strip()
            rstatus = str(run.get("status") or "").strip().lower()
            if not rid:
                continue
            prev_status = self._hydrated_runs.get(rid)
            detail = run
            if rstatus == "completed" and prev_status != "completed":
                try:
                    detail = client.get_run(rid)
                except IPGuardClientError:
                    detail = run
            count = project_run_to_proxies(detail)
            synced += count
            if rstatus in ("completed", "failed", "cancelled"):
                try:
                    from . import proxy_bridge
                    proxy_bridge.release_managed_relays_for_run(rid)
                except Exception:  # noqa: BLE001
                    pass
                if rstatus in ("completed", "cancelled"):
                    self._hydrated_runs[rid] = rstatus
                    if len(self._hydrated_runs) > 1000:
                        self._hydrated_runs.clear()
        return synced

    def status(self) -> dict[str, Any]:
        with self._lock:
            mode = self._mode
            if self._proc is None and not self._base_url:
                try:
                    mode = str(db.get_setting("ipguard_mode", mode) or mode).strip().lower()
                except Exception:  # noqa: BLE001
                    pass
            base_url = self._base_url
            proc = self._proc
            running = proc is not None and proc.poll() is None
            pid = int(proc.pid) if running and proc is not None else None
            binary = find_sidecar_binary()
            binary_path = str(binary) if binary else self._binary_path
            last_error = self._last_error
            client = self.get_client()

        healthy = False
        info: dict[str, Any] = {}
        if client is not None:
            try:
                h = client.health(timeout=2.0)
                healthy = str(h.get("status") or "").lower() == "ok"
                if healthy:
                    info = client.info()
            except IPGuardClientError as exc:
                last_error = exc.message

        return {
            "mode": mode,
            "running": running if mode == "sidecar" else (mode == "remote" and healthy),
            "healthy": healthy,
            "base_url": base_url if mode == "remote" else ("loopback" if base_url else ""),
            "pid": pid,
            "binary_path": binary_path,
            "binary_available": bool(binary_path),
            "last_error": last_error,
            "info": info,
            "capabilities": {
                "tiers": info.get("tiers", ["L1", "L2", "L3"]),
                "profiles": info.get("profiles", {}),
                "max_batch": info.get("max_batch", 50),
                "max_browser_artifacts": info.get("max_browser_artifacts", 22),
            },
            "queue_depth": {
                "max_concurrent_runs": info.get("max_concurrent_runs", 0),
                "browser_concurrency": info.get("browser_concurrency", 0),
            },
        }


sidecar_manager = IPGuardSidecarManager()


def start() -> dict[str, Any]:
    return sidecar_manager.start()


def stop() -> None:
    sidecar_manager.stop()


def restart() -> dict[str, Any]:
    return sidecar_manager.restart()


def status() -> dict[str, Any]:
    return sidecar_manager.status()


def get_client() -> IPGuardClient | None:
    return sidecar_manager.get_client()


def sync_projections_once(*, limit: int = 50) -> int:
    return sidecar_manager.sync_projections_once(limit=limit)

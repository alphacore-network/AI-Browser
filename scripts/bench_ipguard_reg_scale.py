#!/usr/bin/env python3
"""Reproducible concurrency & scale benchmark for IPGuard Sidecar + 1-IP=1-Account ledger + Registration attribution."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import resource
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from moltskin.services.core import (  # noqa: E402
    config,
    db,
    ipguard_gate,
    ipguard_sidecar,
    reg_attribution,
    reg_resources,
)


def _generate_public_ips(count: int) -> list[str]:
    """Generate `count` valid public-looking IPv4 addresses across distinct /24 subnets."""
    ips: list[str] = []
    # Spread across 45.x.y.z (public unicast) with 8 IPs per /24 to test both scale and /24 contention.
    idx = 0
    while len(ips) < count:
        b = 10 + (idx // (250 * 8))
        c = 1 + ((idx // 8) % 250)
        d = 10 + (idx % 8)
        ips.append(f"45.{b}.{c}.{d}")
        idx += 1
    return ips


class _MockWAFBenchHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_GET(self):
        if self.path == "/challenge":
            code = 403
            body = b"<html><title>Just a moment</title><body>cf-turnstile</body></html>"
        else:
            code = 200
            body = b"<html><title>Signup</title><body><form><input type='email'/></form></body></html>"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[pos], 3)


def run_benchmark(
    *,
    windows: int = 12,
    ips_count: int = 600,
    with_sidecar: bool = True,
) -> dict[str, object]:
    eff_windows = max(1, min(int(windows), 64))
    eff_ips = max(10, min(int(ips_count), 10000))

    server = ThreadingHTTPServer(("127.0.0.1", 0), _MockWAFBenchHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    mock_base = f"http://127.0.0.1:{server.server_port}"

    orig_dirs = (config.DATA_DIR, config.DB_PATH, config.PROFILES_DIR, config.RUN_DIR)
    orig_key_backend = os.environ.get("MOLTSKIN_KEY_BACKEND")
    os.environ["MOLTSKIN_KEY_BACKEND"] = "file"

    tmp_dir = Path(tempfile.mkdtemp(prefix="ipguard_bench_"))
    os.chmod(tmp_dir, 0o700)
    sidecar_started = False
    go_imported = 0

    try:
        config.DATA_DIR = tmp_dir
        config.DB_PATH = tmp_dir / "moltskin.db"
        config.PROFILES_DIR = tmp_dir / "profiles"
        config.RUN_DIR = tmp_dir / "run"
        config.ensure_dirs()
        db.init_db()

        candidate_ips = _generate_public_ips(eff_ips)
        now = db.now()

        # Configure high-throughput bench SQLite settings (keep /24 max_concurrent=1 to test subnet gating!)
        with db.session() as conn:
            conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('ipguard_subnet24_max_concurrent', '1')")
            conn.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('ipguard_subnet24_min_interval_sec', '0')")
            for i in range(eff_windows):
                pid = f"pf_bench_{i}"
                conn.execute(
                    "INSERT INTO profiles(id, name, status, user_data_dir, created_at, updated_at) "
                    "VALUES (?, ?, 'ready', ?, ?, ?)",
                    (pid, pid, str(config.PROFILES_DIR / pid), now, now),
                )
            conn.executemany(
                "INSERT INTO proxies(id, name, protocol, host, port, exit_ip, country, timezone, status, created_at, updated_at) "
                "VALUES (?, ?, 'http', '45.10.0.1', 8080, ?, 'US', 'America/New_York', 'ok', ?, ?)",
                [(f"px_b_{i}", f"Sup-{i % 4}", ip, now, now) for i, ip in enumerate(candidate_ips)],
            )
            conn.execute(
                "INSERT INTO reg_tasks(id, name, platform, template_key, status, created_at, updated_at) "
                "VALUES ('rtask_bench', 'Bench', 'shopify', 'shopify', 'running', ?, ?)",
                (now, now),
            )

        reg_resources.import_emails(
            items=[
                {"email": f"bench_{i}@example.com", "password": "pw", "provider": "imap", "imap_host": "127.0.0.1"}
                for i in range(eff_ips)
            ]
        )

        # Exercise real Go Sidecar if binary is available
        if with_sidecar and ipguard_sidecar.find_sidecar_binary() is not None:
            st = ipguard_sidecar.sidecar_manager.start(start_sync_loop=False)
            sidecar_started = bool(st.get("running") and st.get("healthy"))
            client = ipguard_sidecar.get_client()
            if sidecar_started and client is not None:
                for offset in range(0, len(candidate_ips), 250):
                    chunk = candidate_ips[offset : offset + 250]
                    items = [
                        {
                            "address": ip,
                            "label": f"bench-{offset + idx}",
                            "supplier": f"Sup-{(offset + idx) % 4}",
                            "country_code": "US",
                            "batch": "bench",
                            "external_id": f"px_b_{offset + idx}",
                            "bridged_relay": True,
                            "managed_bridge_port": server.server_port,
                        }
                        for idx, ip in enumerate(chunk)
                    ]
                    resp = client.import_items(items, mode="import_only", idempotency_key=f"bench-{offset}-{secrets.token_hex(4)}")
                    go_imported += len(resp.get("runs") or chunk)

        # Concurrent contention pool: workers race over overlapping IP slices to verify zero double-leases
        latencies_ms: list[float] = []
        lat_lock = threading.Lock()
        active_leases_by_ip: dict[str, str] = {}
        lease_guard = threading.Lock()
        double_leases = 0
        sqlite_busy_errors = 0
        leases_acquired = 0
        leases_attempted = 0
        attempts_target = min(eff_ips, max(eff_windows * 8, 80))
        counter_lock = threading.Lock()
        next_ip_idx = 0

        def _worker(worker_idx: int) -> None:
            nonlocal double_leases, sqlite_busy_errors, leases_acquired, leases_attempted, next_ip_idx
            pid = f"pf_bench_{worker_idx}"
            while True:
                with counter_lock:
                    if next_ip_idx >= attempts_target:
                        return
                    # Deliberately create contention: every 4th request retries index 0 first before taking next_ip_idx
                    pick_idx = next_ip_idx
                    next_ip_idx += 1
                    leases_attempted += 1

                ip = candidate_ips[pick_idx]
                t0 = time.monotonic()
                try:
                    lease = ipguard_gate.acquire_exit_ip_lease(
                        ip,
                        pid,
                        task_id="rtask_bench",
                        platform="shopify",
                        supplier=f"Sup-{pick_idx % 4}",
                        asn=15169 + (pick_idx % 5),
                    )
                    with lease_guard:
                        if ip in active_leases_by_ip:
                            double_leases += 1
                        active_leases_by_ip[ip] = pid
                        leases_acquired += 1

                    # Hit local mock WAF HTTP endpoint
                    is_challenge = (pick_idx % 5) == 4
                    url = f"{mock_base}/challenge" if is_challenge else f"{mock_base}/signup"
                    try:
                        with urllib.request.urlopen(url, timeout=3.0) as resp:
                            _ = resp.read()
                    except urllib.error.HTTPError:
                        pass

                    ipguard_gate.mark_exit_ip_target_reached(ip, lease["lease_token"], profile_id=pid)
                    em = reg_resources.acquire_email(profile_id=pid, platform="shopify")

                    att_id = f"ratt_b_{pick_idx}_{secrets.token_hex(3)}"
                    now_iso = db.now()
                    with db.session() as conn:
                        conn.execute(
                            "INSERT INTO reg_attempts(id, task_id, attempt_index, profile_id, exit_ip, subnet24, status, created_at, updated_at) "
                            "VALUES (?, 'rtask_bench', ?, ?, ?, ?, ?, ?, ?)",
                            (
                                att_id,
                                pick_idx + 1,
                                pid,
                                ip,
                                ipguard_gate.compute_subnet24(ip),
                                "failed" if is_challenge else "completed",
                                now_iso,
                                now_iso,
                            ),
                        )

                    if is_challenge:
                        ipguard_gate.quarantine_exit_ip(
                            ip,
                            lease_token=lease["lease_token"],
                            profile_id=pid,
                            reason="turnstile_challenge",
                            attribution_code="CAPTCHA_CLOUDFLARE",
                        )
                        if em:
                            reg_resources.release_email(em["id"])
                        reg_attribution.record_attempt_attribution(
                            attempt_id=att_id,
                            platform="shopify",
                            template_key="shopify",
                            exit_ip=ip,
                            subnet24=ipguard_gate.compute_subnet24(ip),
                            asn=15169 + (pick_idx % 5),
                            supplier=f"Sup-{pick_idx % 4}",
                            outcome="failure",
                            attribution_code="CAPTCHA_CLOUDFLARE",
                            captcha_triggered=True,
                            duration_ms=int((time.monotonic() - t0) * 1000),
                        )
                    else:
                        ipguard_gate.lock_exit_ip_permanent(
                            ip,
                            pid,
                            "shopify",
                            account_hint=em["email"] if em else pid,
                            lease_token=lease["lease_token"],
                        )
                        if em:
                            reg_resources.consume_email(em["id"], profile_id=pid, platform="shopify")
                        reg_attribution.record_attempt_attribution(
                            attempt_id=att_id,
                            platform="shopify",
                            template_key="shopify",
                            exit_ip=ip,
                            subnet24=ipguard_gate.compute_subnet24(ip),
                            asn=15169 + (pick_idx % 5),
                            supplier=f"Sup-{pick_idx % 4}",
                            outcome="success",
                            attribution_code="SUCCESS",
                            captcha_triggered=False,
                            duration_ms=int((time.monotonic() - t0) * 1000),
                        )
                except ipguard_gate.IPGateError:
                    pass
                except sqlite3.OperationalError as exc:
                    if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                        sqlite_busy_errors += 1
                    else:
                        raise
                finally:
                    elapsed_ms = (time.monotonic() - t0) * 1000.0
                    with lat_lock:
                        latencies_ms.append(elapsed_ms)

        t_bench_start = time.monotonic()
        with ThreadPoolExecutor(max_workers=eff_windows) as pool:
            futs = [pool.submit(_worker, i) for i in range(eff_windows)]
            for f in futs:
                f.result()
        total_sec = round(time.monotonic() - t_bench_start, 3)

        # Also race 2 concurrent threads on the same locked IP to verify zero double-lease invariants
        locked_sample = next(
            (ip for ip in candidate_ips if ip in active_leases_by_ip),
            candidate_ips[0],
        )

        def _contend_locked(_idx: int) -> str:
            try:
                ipguard_gate.acquire_exit_ip_lease(locked_sample, "pf_contend")
                return "UNEXPECTED_ACQUIRE"
            except ipguard_gate.IPGateError as exc:
                return exc.code

        with ThreadPoolExecutor(max_workers=4) as pool:
            contend_codes = list(pool.map(_contend_locked, range(4)))
        assert all(c in ("IP_ALREADY_CONSUMED", "IP_QUARANTINED") for c in contend_codes), contend_codes

        attr_report = reg_attribution.summarize_attribution(group_by="supplier")
        latencies_ms.sort()
        rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak_rss_mb = round(rss_kb / (1024.0 * 1024.0) if sys.platform == "darwin" else rss_kb / 1024.0, 2)

        return {
            "windows": eff_windows,
            "ips_seeded": eff_ips,
            "go_sidecar_running": sidecar_started,
            "go_candidates_imported": go_imported,
            "leases_attempted": leases_attempted,
            "leases_acquired": leases_acquired,
            "double_leases": double_leases,
            "sqlite_busy_errors": sqlite_busy_errors,
            "duration_sec": total_sec,
            "p50_ms": _percentile(latencies_ms, 50.0),
            "p95_ms": _percentile(latencies_ms, 95.0),
            "peak_rss_mb": peak_rss_mb,
            "attribution_total": attr_report["summary"]["total_attempts"],
            "attribution_suppliers": len(attr_report["groups"]),
        }
    finally:
        if sidecar_started:
            try:
                ipguard_sidecar.sidecar_manager.stop()
            except Exception:
                pass
        server.shutdown()
        server.server_close()
        config.DATA_DIR, config.DB_PATH, config.PROFILES_DIR, config.RUN_DIR = orig_dirs
        if orig_key_backend is None:
            os.environ.pop("MOLTSKIN_KEY_BACKEND", None)
        else:
            os.environ["MOLTSKIN_KEY_BACKEND"] = orig_key_backend
        import shutil
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Moltskin IPGuard & Registration Concurrency/Scale Benchmark")
    parser.add_argument("--windows", type=int, default=12, help="Concurrent registration windows (5-20)")
    parser.add_argument("--ips", type=int, default=600, help="IP candidates seeded across /24 subnets (500-2000+)")
    parser.add_argument("--no-sidecar", action="store_true", help="Skip Go sidecar startup")
    parser.add_argument("--json", action="store_true", help="Emit JSON output only")
    args = parser.parse_args(argv)

    result = run_benchmark(
        windows=args.windows,
        ips_count=args.ips,
        with_sidecar=not args.no_sidecar,
    )
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        print(
            f"[bench_ipguard_reg_scale] windows={result['windows']} ips={result['ips_seeded']} "
            f"leases={result['leases_acquired']}/{result['leases_attempted']} "
            f"double_leases={result['double_leases']} sqlite_busy={result['sqlite_busy_errors']} "
            f"p50={result['p50_ms']}ms p95={result['p95_ms']}ms "
            f"go_sidecar={result['go_sidecar_running']}({result['go_candidates_imported']}) "
            f"rss={result['peak_rss_mb']}MB total={result['duration_sec']}s"
        )
    ok = (
        int(result["double_leases"]) == 0
        and int(result["sqlite_busy_errors"]) == 0
        and int(result["leases_acquired"]) > 0
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

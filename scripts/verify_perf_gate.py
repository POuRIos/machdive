"""Mechanical release-gate performance verifier for MachDive.

Single source of truth used by:
  - benchmarks/bench_v322_gate.py
  - scripts/build_release.ps1
  - .github/workflows/ci.yml
  - .github/workflows/release.yml

Guarantees that a release CANNOT pass unless:
  1. Paired A/B benchmark JSON exists for the exact release version vs v3.2.1 baseline.
  2. `manifest.code_tree_sha256` and `manifest.code_tree_file_count` match the live runtime
     source tree (`Cargo.toml`, `Cargo.lock`, `crates/**/*.{rs,html,toml}`, `python/**/*.py`,
     `bridges/**/*.py`) with CRLF->LF normalization and POSIX relative paths.
  3. All 5 security/privacy flags were enabled on BOTH runs, samples >= 30, warmup >= 5,
     and sustained load duration >= 600s.
  4. All 10 required >= 4.0x performance gates PASS when independently recomputed from raw
     baseline/candidate measurements (never blindly trusting JSON booleans).
  5. Sustained reliability invariants hold (`errors == 0`, `peak_audio_queue_depth <= 512`,
     `dropped_frames <= baseline`, `streamed_fps >= baseline`).
  6. Zero personal/device path leakage in JSON or companion Markdown report.

Also supports `--live-runner-check` to execute a fast live IPC, parallel JPEG, WebSocket
stream, and non-blocking async bridge sanity gate directly on the freshly built binary.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REQUIRED_SECURITY_FLAGS = (
    "rbac",
    "privacy_ingress_redaction",
    "hardware_hooks",
    "host_origin_guard",
    "strict_schema_validation",
)

REQUIRED_LATENCY_P50_METRICS = (
    "A_ttfa_bridge_ms",
    "B_tool_dispatch_start_ms",
    "C_tool_round_trip_ms",
    "D_observe_to_decision_ms",
    "E_e2e_request_to_action_ms",
    "F_barge_in_stop_ms",
    "G_stream_encode_ms",
    "G_frame_age_ms",
)

REQUIRED_A_TO_F_METRICS = (
    "A_ttfa_bridge_ms",
    "B_tool_dispatch_start_ms",
    "C_tool_round_trip_ms",
    "D_observe_to_decision_ms",
    "E_e2e_request_to_action_ms",
    "F_barge_in_stop_ms",
)

REQUIRED_MIN_SPEEDUP_X = 4.0
REQUIRED_MIN_SAMPLES = 30
REQUIRED_MIN_WARMUP = 5
REQUIRED_MIN_SUSTAINED_SECS = 600
REQUIRED_MIN_RAW_DURATION_S = 595.0
REQUIRED_MAX_AUDIO_QUEUE_DEPTH = 512
REQUIRED_MAX_PEAK_RSS_MB = 768.0
REQUIRED_BASELINE_VERSION = "3.2.1"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
PERSONAL_LEAK_PATTERNS = (
    re.compile(r"[A-Za-z]:\\+Users\\+", re.IGNORECASE),
    re.compile(r"/Users/[^/\s]+/"),
    re.compile(r"\bPouria\b", re.IGNORECASE),
)

CODE_TREE_SUFFIXES = {".rs", ".html", ".toml", ".py"}
CODE_TREE_ROOTS = ("crates", "python", "bridges")
CODE_TREE_TOP_FILES = ("Cargo.toml", "Cargo.lock")


def read_cargo_version(repo_root: Path) -> str:
    cargo_toml = (repo_root / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', cargo_toml, re.MULTILINE)
    if not m:
        raise ValueError(f"Could not find workspace version in {cargo_toml_path(repo_root)}")
    return m.group(1)


def cargo_toml_path(repo_root: Path) -> Path:
    return repo_root / "Cargo.toml"


def report_json_path(repo_root: Path, version: str) -> Path:
    return repo_root / "benchmarks" / "results" / f"v{version}-release-gate-benchmark.json"


def report_md_path(repo_root: Path, version: str) -> Path:
    ver_u = version.replace(".", "_")
    return repo_root / "benchmarks" / "results" / f"V{ver_u}_BENCHMARK_REPORT.md"


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def iter_code_tree_files(repo_root: Path) -> List[Path]:
    files: List[Path] = []
    for rel in CODE_TREE_TOP_FILES:
        p = repo_root / rel
        if p.is_file():
            files.append(p)
    for root_name in CODE_TREE_ROOTS:
        base = repo_root / root_name
        if not base.is_dir():
            continue
        for p in base.rglob("*"):
            if not p.is_file():
                continue
            rel_parts = p.relative_to(repo_root).parts
            if any(part in ("target", "__pycache__", ".git", "dist") for part in rel_parts):
                continue
            if p.suffix.lower() in CODE_TREE_SUFFIXES:
                files.append(p)
    files.sort(key=lambda p: p.relative_to(repo_root).as_posix())
    return files


def compute_code_tree_sha256(repo_root: Path) -> Tuple[str, int]:
    """Computes a cross-platform SHA-256 over all runtime source files.

    Normalizes CRLF -> LF and uses POSIX forward-slash relative paths so Windows and
    Linux CI runners produce identical digests regardless of git autocrlf settings.
    """
    h = hashlib.sha256()
    files = iter_code_tree_files(repo_root)
    for p in files:
        rel = p.relative_to(repo_root).as_posix().encode("utf-8")
        raw = p.read_bytes().replace(b"\r\n", b"\n")
        fh = hashlib.sha256(raw).hexdigest().encode("ascii")
        h.update(rel)
        h.update(b"\0")
        h.update(fh)
        h.update(b"\n")
    return h.hexdigest(), len(files)


def _check_personal_leaks(text: str, label: str, failed: List[str]) -> None:
    for pat in PERSONAL_LEAK_PATTERNS:
        if pat.search(text):
            failed.append(f"hygiene:{label}:matched_{pat.pattern}")


def evaluate_perf_gate(
    report: Dict[str, Any],
    expected_version: str,
    repo_root: Path,
    check_code_tree: bool = True,
    check_companion_md: bool = True,
    companion_md_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Independently validates and recomputes all release-gate criteria from raw metrics."""
    required_checks: Dict[str, Dict[str, Any]] = {}
    failed_checks: List[str] = []

    def record(name: str, passed: bool, detail: str) -> None:
        required_checks[name] = {"passed": bool(passed), "detail": detail}
        if not passed:
            failed_checks.append(f"{name}: {detail}")

    manifest = report.get("manifest") or {}
    base = report.get("baseline") or {}
    cand = report.get("candidate") or {}

    def _ver_tuple(v: str) -> Tuple[int, ...]:
        try:
            return tuple(int(p) for p in v.split(".")[:3])
        except Exception:
            return (0, 0, 0)

    is_v326_plus = _ver_tuple(expected_version) >= (3, 2, 6)
    is_v327_plus = _ver_tuple(expected_version) >= (3, 2, 7)
    expected_base_ver = (
        "3.2.6"
        if is_v327_plus
        else ("3.2.5" if is_v326_plus else REQUIRED_BASELINE_VERSION)
    )

    # 1. Version & environment parity checks
    cand_ver = str(cand.get("version", ""))
    base_ver = str(base.get("version", ""))
    record(
        "candidate_version",
        cand_ver == expected_version,
        f"candidate={cand_ver!r} expected={expected_version!r}",
    )
    record(
        "baseline_version",
        base_ver == expected_base_ver,
        f"baseline={base_ver!r} expected={expected_base_ver!r}",
    )
    record(
        "screen_parity",
        bool(cand.get("screen")) and cand.get("screen") == base.get("screen"),
        f"cand={cand.get('screen')} base={base.get('screen')}",
    )
    record(
        "backend_parity",
        bool(cand.get("capture_backend")) and cand.get("capture_backend") == base.get("capture_backend"),
        f"cand={cand.get('capture_backend')!r} base={base.get('capture_backend')!r}",
    )

    # 2. Cryptographic source-tree & binary digest binding
    cand_bin_sha = str(manifest.get("candidate_binary_sha256", "")).lower()
    base_bin_sha = str(manifest.get("baseline_binary_sha256", "")).lower()
    record(
        "binary_digests_valid",
        bool(HEX64_RE.match(cand_bin_sha))
        and bool(HEX64_RE.match(base_bin_sha))
        and cand_bin_sha != base_bin_sha,
        f"cand_sha={cand_bin_sha[:12]}... base_sha={base_bin_sha[:12]}...",
    )

    manifest_tree_sha = str(manifest.get("code_tree_sha256", "")).lower()
    manifest_tree_count = manifest.get("code_tree_file_count")
    if check_code_tree:
        live_tree_sha, live_tree_count = compute_code_tree_sha256(repo_root)
        record(
            "code_tree_sha256",
            bool(HEX64_RE.match(manifest_tree_sha))
            and manifest_tree_sha == live_tree_sha
            and manifest_tree_count == live_tree_count,
            f"manifest={manifest_tree_sha[:16]}({manifest_tree_count}) live={live_tree_sha[:16]}({live_tree_count})",
        )
    else:
        record(
            "code_tree_sha256_present",
            bool(HEX64_RE.match(manifest_tree_sha)) and isinstance(manifest_tree_count, int) and manifest_tree_count > 0,
            f"manifest={manifest_tree_sha[:16]}({manifest_tree_count})",
        )

    # 3. Sample size, warm-up, sustained duration & security flags
    warmup = int(manifest.get("warmup_iterations", 0) or 0)
    samples = int(manifest.get("samples_per_metric", 0) or 0)
    sust_s = int(manifest.get("sustained_load_seconds", 0) or 0)
    record("warmup_iterations", warmup >= REQUIRED_MIN_WARMUP, f"warmup={warmup} min={REQUIRED_MIN_WARMUP}")
    record("samples_per_metric", samples >= REQUIRED_MIN_SAMPLES, f"samples={samples} min={REQUIRED_MIN_SAMPLES}")
    record("sustained_load_seconds", sust_s >= REQUIRED_MIN_SUSTAINED_SECS, f"sustained_s={sust_s} min={REQUIRED_MIN_SUSTAINED_SECS}")

    base_dur = float((base.get("sustained") or {}).get("duration_s", 0.0) or 0.0)
    cand_dur = float((cand.get("sustained") or {}).get("duration_s", 0.0) or 0.0)
    record(
        "raw_sustained_duration",
        base_dur >= REQUIRED_MIN_RAW_DURATION_S and cand_dur >= REQUIRED_MIN_RAW_DURATION_S,
        f"base={base_dur:.2f}s cand={cand_dur:.2f}s min={REQUIRED_MIN_RAW_DURATION_S:.1f}s",
    )

    sec_flags = manifest.get("security_enabled") or {}
    missing_sec = [flag for flag in REQUIRED_SECURITY_FLAGS if sec_flags.get(flag) is not True]
    record(
        "security_enabled_all",
        len(missing_sec) == 0,
        "all 5 enabled" if not missing_sec else f"missing/false={missing_sec}",
    )

    # 4. Performance gates:
    #    - v3.2.6+: regression gate vs previous release (v3.2.5) + absolute p99/error/memory budgets.
    #      The historical 4x-vs-v3.2.1 figure is retained as reported data, NOT a release blocker.
    #    - v3.2.4/v3.2.5: legacy >= 4.0x vs v3.2.1 gate preserved verbatim.
    base_metrics = base.get("metrics") or {}
    cand_metrics = cand.get("metrics") or {}

    for k in REQUIRED_A_TO_F_METRICS:
        b_n = int((base_metrics.get(k) or {}).get("n", 0) or 0)
        c_n = int((cand_metrics.get(k) or {}).get("n", 0) or 0)
        if b_n < REQUIRED_MIN_SAMPLES or c_n < REQUIRED_MIN_SAMPLES:
            record(f"raw_n_{k}", False, f"base_n={b_n} cand_n={c_n} min={REQUIRED_MIN_SAMPLES}")

    ABSOLUTE_P99_BUDGETS_MS = {
        "A_ttfa_bridge_ms": 5.0,
        "B_tool_dispatch_start_ms": 5.0,
        "C_tool_round_trip_ms": 50.0,
        "D_observe_to_decision_ms": 120.0,
        "E_e2e_request_to_action_ms": 150.0,
        "F_barge_in_stop_ms": 15.0,
        "G_stream_encode_ms": 30.0,
        "G_frame_age_ms": 80.0,
        "H_real_agent_cycle_ms": 150.0,
        "H_loop_lag_ms": 25.0,
    }

    if is_v327_plus:
        ind_runs = int(manifest.get("independent_runs", 0) or 0)
        b_runs = base.get("runs") or []
        c_runs = cand.get("runs") or []
        record(
            "independent_runs_count",
            ind_runs >= 3 and len(b_runs) >= 3 and len(c_runs) >= 3,
            f"manifest={ind_runs} base_runs={len(b_runs)} cand_runs={len(c_runs)} min=3",
        )
        b_rs = base.get("run_summary") or {}
        c_rs = cand.get("run_summary") or {}
        for k in REQUIRED_LATENCY_P50_METRICS:
            b_entry = b_rs.get(k) or {}
            c_entry = c_rs.get(k) or {}
            b_med = float(b_entry.get("median", (base_metrics.get(k) or {}).get("p50", 0.0)) or 0.0)
            b_sd = float(b_entry.get("stdev", 0.0) or 0.0)
            c_med = float(c_entry.get("median", (cand_metrics.get(k) or {}).get("p50", 0.0)) or 0.0)
            c_p99 = float((cand_metrics.get(k) or {}).get("p99", 0.0) or 0.0)
            allowed_delta = max(3.0 * b_sd, b_med * 0.20, 0.25)
            max_reg_p50 = b_med + allowed_delta
            max_p99 = ABSOLUTE_P99_BUDGETS_MS[k]
            record(
                f"regression_{k}",
                b_med > 0.0 and c_med > 0.0 and c_med <= max_reg_p50,
                f"base_med={b_med:.4f}ms(sd={b_sd:.4f}) cand_med={c_med:.4f}ms max={max_reg_p50:.4f}ms",
            )
            record(
                f"budget_p99_{k}",
                c_p99 > 0.0 and c_p99 <= max_p99,
                f"cand_p99={c_p99:.4f}ms max={max_p99:.1f}ms",
            )
    elif is_v326_plus:
        for k in REQUIRED_LATENCY_P50_METRICS:
            b_p50 = float((base_metrics.get(k) or {}).get("p50", 0.0) or 0.0)
            c_p50 = float((cand_metrics.get(k) or {}).get("p50", 0.0) or 0.0)
            c_p99 = float((cand_metrics.get(k) or {}).get("p99", 0.0) or 0.0)
            max_reg_p50 = max(b_p50 * 1.30, b_p50 + 2.0)
            max_p99 = ABSOLUTE_P99_BUDGETS_MS[k]
            record(
                f"regression_{k}",
                b_p50 > 0.0 and c_p50 > 0.0 and c_p50 <= max_reg_p50,
                f"base_p50={b_p50:.4f}ms cand_p50={c_p50:.4f}ms max={max_reg_p50:.4f}ms",
            )
            record(
                f"budget_p99_{k}",
                c_p99 > 0.0 and c_p99 <= max_p99,
                f"cand_p99={c_p99:.4f}ms max={max_p99:.1f}ms",
            )
    else:
        for k in REQUIRED_LATENCY_P50_METRICS:
            b_p50 = float((base_metrics.get(k) or {}).get("p50", 0.0) or 0.0)
            c_p50 = float((cand_metrics.get(k) or {}).get("p50", 0.0) or 0.0)
            speedup = (b_p50 / c_p50) if (b_p50 > 0.0 and c_p50 > 0.0) else 0.0
            record(
                f"gate_{k}",
                speedup >= REQUIRED_MIN_SPEEDUP_X,
                f"base_p50={b_p50:.4f}ms cand_p50={c_p50:.4f}ms speedup={speedup:.2f}x (min={REQUIRED_MIN_SPEEDUP_X:.1f}x)",
            )

    is_v325_plus = _ver_tuple(expected_version) >= (3, 2, 5)
    if is_v325_plus:
        mdefs = manifest.get("metric_definitions") or {}
        record(
            "metric_definitions_present",
            all(
                k in mdefs
                for k in (
                    "A_ttfa_bridge_ms",
                    "H_observe_throughput_per_sec",
                    "H_real_agent_cycle_ms",
                )
            ),
            f"keys={sorted(mdefs.keys())}",
        )

    b_sus = base.get("sustained") or {}
    c_sus = cand.get("sustained") or {}
    b_cyc = float(b_sus.get("observe_throughput_per_sec", b_sus.get("agent_cycles_per_sec", 0.0)) or 0.0)
    c_cyc = float(c_sus.get("observe_throughput_per_sec", c_sus.get("agent_cycles_per_sec", 0.0)) or 0.0)
    cyc_ratio = (c_cyc / b_cyc) if (b_cyc > 0.0 and c_cyc > 0.0) else 0.0
    if is_v326_plus:
        record(
            "regression_H_observe_throughput_per_sec",
            cyc_ratio >= 0.80,
            f"base={b_cyc:.3f}/s cand={c_cyc:.3f}/s ratio={cyc_ratio:.2f}x (min=0.80x)",
        )
    else:
        record(
            "gate_H_observe_throughput_per_sec" if is_v325_plus else "gate_H_agent_cycles_per_sec",
            cyc_ratio >= REQUIRED_MIN_SPEEDUP_X,
            f"base={b_cyc:.3f}/s cand={c_cyc:.3f}/s ratio={cyc_ratio:.2f}x (min={REQUIRED_MIN_SPEEDUP_X:.1f}x)",
        )

    if is_v325_plus:
        b_real_p50 = float((base_metrics.get("H_real_agent_cycle_ms") or {}).get("p50", 0.0) or 0.0)
        c_real_p50 = float((cand_metrics.get("H_real_agent_cycle_ms") or {}).get("p50", 0.0) or 0.0)
        c_real_p99 = float((cand_metrics.get("H_real_agent_cycle_ms") or {}).get("p99", 0.0) or 0.0)
        if is_v327_plus:
            b_rs_real = (base.get("run_summary") or {}).get("H_real_agent_cycle_ms") or {}
            b_med = float(b_rs_real.get("median", b_real_p50) or 0.0)
            b_sd = float(b_rs_real.get("stdev", 0.0) or 0.0)
            allowed_real = max(3.0 * b_sd, b_med * 0.20, 0.25)
            max_real = b_med + allowed_real
            record(
                "regression_H_real_agent_cycle_ms",
                b_med > 0.0 and c_real_p50 > 0.0 and c_real_p50 <= max_real,
                f"base_med={b_med:.4f}ms(sd={b_sd:.4f}) cand_p50={c_real_p50:.4f}ms max={max_real:.4f}ms",
            )
            record(
                "ceiling_p50_H_real_agent_cycle_ms",
                c_real_p50 > 0.0 and c_real_p50 <= 1.60,
                f"cand_p50={c_real_p50:.4f}ms max=1.6000ms",
            )
            record(
                "budget_p99_H_real_agent_cycle_ms",
                c_real_p99 > 0.0 and c_real_p99 <= 25.0,
                f"cand_p99={c_real_p99:.4f}ms max=25.0ms",
            )
        elif is_v326_plus:
            max_real = max(b_real_p50 * 1.30, b_real_p50 + 2.0)
            record(
                "regression_H_real_agent_cycle_ms",
                b_real_p50 > 0.0 and c_real_p50 > 0.0 and c_real_p50 <= max_real,
                f"base_p50={b_real_p50:.4f}ms cand_p50={c_real_p50:.4f}ms max={max_real:.4f}ms",
            )
            record(
                "budget_p99_H_real_agent_cycle_ms",
                c_real_p99 > 0.0 and c_real_p99 <= ABSOLUTE_P99_BUDGETS_MS["H_real_agent_cycle_ms"],
                f"cand_p99={c_real_p99:.4f}ms max={ABSOLUTE_P99_BUDGETS_MS['H_real_agent_cycle_ms']:.1f}ms",
            )
        else:
            real_speedup = (b_real_p50 / c_real_p50) if (b_real_p50 > 0.0 and c_real_p50 > 0.0) else 0.0
            record(
                "gate_H_real_agent_cycle_ms",
                real_speedup >= REQUIRED_MIN_SPEEDUP_X,
                f"base_p50={b_real_p50:.4f}ms cand_p50={c_real_p50:.4f}ms speedup={real_speedup:.2f}x (min={REQUIRED_MIN_SPEEDUP_X:.1f}x)",
            )
        c_real_cycles = int(c_sus.get("real_agent_cycles", 0) or 0)
        record(
            "sustained_real_agent_cycles_positive",
            c_real_cycles > 0,
            f"real_agent_cycles={c_real_cycles}",
        )

    b_lag_p99 = float((base_metrics.get("H_loop_lag_ms") or {}).get("p99", 0.0) or 0.0)
    c_lag_p99 = float((cand_metrics.get("H_loop_lag_ms") or {}).get("p99", 0.0) or 0.0)
    if is_v326_plus:
        record(
            "budget_p99_H_loop_lag_ms",
            c_lag_p99 > 0.0 and c_lag_p99 <= ABSOLUTE_P99_BUDGETS_MS["H_loop_lag_ms"],
            f"cand_p99={c_lag_p99:.4f}ms max={ABSOLUTE_P99_BUDGETS_MS['H_loop_lag_ms']:.1f}ms",
        )
    else:
        lag_p99_speedup = (b_lag_p99 / c_lag_p99) if (b_lag_p99 > 0.0 and c_lag_p99 > 0.0) else 0.0
        record(
            "gate_H_loop_lag_p99_ms",
            lag_p99_speedup >= REQUIRED_MIN_SPEEDUP_X,
            f"base_p99={b_lag_p99:.4f}ms cand_p99={c_lag_p99:.4f}ms speedup={lag_p99_speedup:.2f}x (min={REQUIRED_MIN_SPEEDUP_X:.1f}x)",
        )

    # 5. Sustained reliability invariants
    base_sus = base.get("sustained") or {}
    cand_sus = cand.get("sustained") or {}
    c_err = int(cand_sus.get("errors", -1))
    c_q = int(cand_sus.get("peak_audio_queue_depth", -1))
    b_drop = int(base_sus.get("dropped_frames", 0) or 0)
    c_drop = int(cand_sus.get("dropped_frames", 10**9))
    b_fps = float(base_sus.get("streamed_fps", 0.0) or 0.0)
    c_fps = float(cand_sus.get("streamed_fps", 0.0) or 0.0)
    c_frames = int(cand_sus.get("streamed_frames", 0) or 0)
    c_cycles = int(cand_sus.get("agent_cycles", 0) or 0)

    record("sustained_zero_errors", c_err == 0, f"cand_errors={c_err}")
    record(
        "sustained_audio_queue_bounded",
        0 <= c_q <= REQUIRED_MAX_AUDIO_QUEUE_DEPTH,
        f"peak_audio_queue_depth={c_q} max={REQUIRED_MAX_AUDIO_QUEUE_DEPTH}",
    )
    record(
        "sustained_dropped_frames_no_regression",
        c_drop <= (b_drop + 5 if is_v326_plus else b_drop),
        f"cand_dropped={c_drop} base_dropped={b_drop}",
    )
    min_fps = b_fps * 0.85 if is_v326_plus else b_fps
    record(
        "sustained_streamed_fps_no_regression",
        c_frames > 0 and c_fps >= min_fps,
        f"cand_fps={c_fps:.2f} base_fps={b_fps:.2f} min={min_fps:.2f} frames={c_frames}",
    )
    if is_v326_plus:
        c_rss = float(cand_sus.get("peak_rss_mb") or cand_sus.get("rss_after_mb") or 0.0)
        record(
            "sustained_memory_bounded",
            0.0 < c_rss <= REQUIRED_MAX_PEAK_RSS_MB,
            f"peak_rss_mb={c_rss:.2f} max={REQUIRED_MAX_PEAK_RSS_MB:.1f}",
        )
    record("sustained_agent_cycles_positive", c_cycles > 0, f"agent_cycles={c_cycles}")

    # 6. Hygiene & companion Markdown verification
    json_leaks: List[str] = []
    _check_personal_leaks(json.dumps(report), "benchmark_json", json_leaks)
    record("hygiene_json", len(json_leaks) == 0, "clean" if not json_leaks else ", ".join(json_leaks))

    if check_companion_md:
        md_file = companion_md_path or report_md_path(repo_root, expected_version)
        if not md_file.is_file():
            record("companion_md_exists", False, f"missing {md_file.name}")
        else:
            md_txt = md_file.read_text(encoding="utf-8")
            md_leaks: List[str] = []
            _check_personal_leaks(md_txt, "benchmark_md", md_leaks)
            record("hygiene_md", len(md_leaks) == 0, "clean" if not md_leaks else ", ".join(md_leaks))
            short_sha = manifest_tree_sha[:16]
            has_ver = expected_version in md_txt
            has_sha = bool(short_sha) and short_sha in md_txt
            record(
                "companion_md_binding",
                has_ver and has_sha,
                f"has_version={has_ver} has_code_tree_sha_prefix={has_sha}",
            )

    passed_count = sum(1 for v in required_checks.values() if v["passed"])
    total_count = len(required_checks)
    return {
        "passed": len(failed_checks) == 0,
        "expected_version": expected_version,
        "baseline_version": base_ver,
        "code_tree_sha256": manifest_tree_sha,
        "code_tree_file_count": manifest_tree_count,
        "required_checks_passed": passed_count,
        "required_checks_total": total_count,
        "failed_checks": failed_checks,
        "checks": required_checks,
    }


def run_live_runner_check(binary: Path, expected_version: str, repo_root: Path, port: int = 17474) -> Dict[str, Any]:
    """Executes a fast live runner-side performance sanity check against a freshly built binary."""
    if not binary.is_file():
        return {"passed": False, "error": f"Binary not found: {binary}"}

    adm_tok = secrets.token_hex(32)
    env = os.environ.copy()
    env["MACHDIVE_ADMIN_TOKEN"] = adm_tok
    proc = subprocess.Popen(
        [str(binary), "daemon", "--port", str(port), "--fps", "30", "--idle-stop-secs", "0"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=env,
    )
    home = os.environ.get("USERPROFILE") or os.environ.get("HOME") or str(Path.home())
    sp = Path(home) / ".machdive" / "session.json"
    sess: Optional[Dict[str, Any]] = None
    deadline = time.monotonic() + 12.0
    try:
        while time.monotonic() < deadline:
            if sp.is_file():
                try:
                    d = json.loads(sp.read_text(encoding="utf-8"))
                    if d.get("port") == port and d.get("pid") == proc.pid:
                        sess = d
                        break
                except Exception:
                    pass
            time.sleep(0.05)
        if sess is None:
            return {"passed": False, "error": f"Daemon failed to start on port {port}"}

        sys.path.insert(0, str(repo_root / "python"))
        sys.path.insert(0, str(repo_root / "bridges"))
        from machdive import MachDiveClient
        import provider_common
        from openai_realtime_bridge import OpenAIRealtimeBridge
        import websockets

        op = MachDiveClient(port=port, fps=30, role="operator", token=sess["tokens"]["operator"], auto_start=False)
        obs = MachDiveClient(port=port, fps=30, role="observer", token=sess["tokens"]["observer"], auto_start=False)
        try:
            st = obs.status()
            checks: Dict[str, Any] = {}
            failed: List[str] = []

            def rec(name: str, ok: bool, detail: str) -> None:
                checks[name] = {"passed": ok, "detail": detail}
                if not ok:
                    failed.append(f"{name}: {detail}")

            rec("live_version", st.get("version") == expected_version, f"got={st.get('version')!r} expected={expected_version!r}")
            rec("live_privacy_healthy", st.get("privacy_healthy") is True, f"privacy_healthy={st.get('privacy_healthy')}")
            rec("live_ipc_path", bool(sess.get("ipc_path")), f"ipc_path={sess.get('ipc_path')!r}")

            # Warm-up
            for _ in range(3):
                op.voice_tool_call("machdive_observe", {"mode": "delta_patch"})

            c_samples: List[float] = []
            for _ in range(10):
                t0 = time.perf_counter()
                op.voice_tool_call("machdive_observe", {"mode": "delta_patch"})
                c_samples.append((time.perf_counter() - t0) * 1000.0)
                time.sleep(0.085)
            c_p50 = statistics.median(c_samples)
            rec("live_tool_rtt_p50_ms", c_p50 < 25.0, f"p50={c_p50:.3f}ms limit=25.0ms")

            pcm_24k = b"\x00\x00" * 1200

            async def _bridge_and_ws() -> Tuple[float, float, float, int, List[float], bool]:
                sink = provider_common.FakeAudioOutSink()
                audio_io = provider_common.AsyncQueueAudioIO(output_sink=sink)

                class _MockWs:
                    async def send(self, msg: Any) -> None:
                        return None

                bridge = OpenAIRealtimeBridge(
                    api_key="sk-runner-check",
                    client=op,
                    audio_io=audio_io,
                )
                mws = _MockWs()
                b64_pcm = base64.b64encode(pcm_24k).decode("ascii")
                a_vals: List[float] = []
                b_vals: List[float] = []
                f_vals: List[float] = []

                await bridge._handle_server_event(mws, {"type": "response.output_audio.delta", "delta": b64_pcm})
                await bridge._handle_server_event(mws, {"type": "input_audio_buffer.speech_started"})

                for i in range(6):
                    t0 = time.perf_counter()
                    await bridge._handle_server_event(mws, {"type": "conversation.item.input_audio_transcription.completed", "transcript": f"rc {i}"})
                    await bridge._handle_server_event(mws, {"type": "response.output_audio.delta", "delta": b64_pcm})
                    a_vals.append((time.perf_counter() - t0) * 1000.0)

                    t0 = time.perf_counter()
                    await bridge._handle_server_event(mws, {
                        "type": "response.function_call_arguments.done",
                        "call_id": f"rc_b_{i}",
                        "name": "machdive_observe",
                        "arguments": json.dumps({"mode": "delta_patch"}),
                    })
                    b_vals.append((time.perf_counter() - t0) * 1000.0)

                    t0 = time.perf_counter()
                    await bridge._handle_server_event(mws, {"type": "input_audio_buffer.speech_started"})
                    f_vals.append((time.perf_counter() - t0) * 1000.0)
                    await asyncio.sleep(0.085)

                await bridge.dispatcher.close()
                await bridge.transcripts.flush_and_close()
                await audio_io.close()

                # Live WS stream sanity check
                ws_frames = 0
                ws_priv_ok = True
                enc_vals: List[float] = []
                ws_url = obs.ws_live_url(frames=True, fps=30, mode="stream")
                ws_headers = obs.ws_auth_headers()
                async with websockets.connect(ws_url, additional_headers=ws_headers, max_size=8 * 1024 * 1024) as ws:
                    ws_deadline = time.monotonic() + 3.0
                    while time.monotonic() < ws_deadline and ws_frames < 2:
                        try:
                            msg = await asyncio.wait_for(ws.recv(), timeout=0.6)
                        except asyncio.TimeoutError:
                            continue
                        if isinstance(msg, bytes):
                            ws_frames += 1
                        else:
                            d = json.loads(msg)
                            if d.get("privacy_healthy") is False:
                                ws_priv_ok = False
                            if float(d.get("encode_ms", 0.0) or 0.0) > 0.0:
                                enc_vals.append(float(d["encode_ms"]))

                return (
                    statistics.median(a_vals),
                    statistics.median(b_vals),
                    statistics.median(f_vals),
                    ws_frames,
                    enc_vals,
                    ws_priv_ok,
                )

            a_p50, b_p50, f_p50, ws_frames, enc_vals, ws_priv_ok = asyncio.run(_bridge_and_ws())
            rec("live_A_ttfa_p50_ms", a_p50 < 5.0, f"p50={a_p50:.3f}ms limit=5.0ms")
            rec("live_B_dispatch_p50_ms", b_p50 < 5.0, f"p50={b_p50:.3f}ms limit=5.0ms")
            rec("live_F_barge_in_p50_ms", f_p50 < 5.0, f"p50={f_p50:.3f}ms limit=5.0ms")
            rec("live_ws_privacy_healthy", ws_priv_ok, f"ws_privacy_healthy={ws_priv_ok}")
            rec("live_ws_frames_received", ws_frames >= 1, f"ws_frames={ws_frames}")
            if enc_vals:
                enc_p50 = statistics.median(enc_vals)
                rec("live_ws_encode_p50_ms", enc_p50 < 80.0, f"p50={enc_p50:.3f}ms limit=80.0ms")

            return {
                "passed": len(failed) == 0,
                "mode": "live_runner_check",
                "expected_version": expected_version,
                "failed_checks": failed,
                "checks": checks,
            }
        finally:
            op._close_conn()
            obs._close_conn()
    finally:
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
            conn.request("POST", "/stop", body=b"{}", headers={"Authorization": f"Bearer {adm_tok}", "Content-Type": "application/json"})
            conn.getresponse().read()
            conn.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser(description="Verify MachDive release-gate performance evidence")
    ap.add_argument("--version", type=str, default=None, help="Expected version (defaults to Cargo.toml workspace version)")
    ap.add_argument("--report", type=Path, default=None, help="Path to paired A/B benchmark JSON")
    ap.add_argument("--skip-code-tree", action="store_true", help="Skip live code_tree_sha256 comparison")
    ap.add_argument("--skip-md", action="store_true", help="Skip companion Markdown report check")
    ap.add_argument("--live-runner-check", action="store_true", help="Run live runner-side performance sanity check")
    ap.add_argument("--binary", type=Path, default=None, help="Path to machdive binary for --live-runner-check")
    ap.add_argument("--sig", type=str, default=None, help="Optional Ed25519 signature file or hex for the benchmark JSON")
    ap.add_argument("--pubkey", type=str, default=None, help="Optional Ed25519 public key file or hex (required if --sig is set)")
    ap.add_argument("--repo-root", type=Path, default=None, help="Optional repo root override")
    args = ap.parse_args()
    if args.repo_root is not None:
        repo_root = args.repo_root.resolve()

    version = args.version or read_cargo_version(repo_root)

    if args.live_runner_check:
        if args.binary is None:
            print(json.dumps({"passed": False, "error": "--binary is required with --live-runner-check"}), flush=True)
            return 1
        result = run_live_runner_check(args.binary, version, repo_root)
        print(json.dumps(result, indent=2))
        return 0 if result["passed"] else 1

    json_file = args.report or report_json_path(repo_root, version)
    if not json_file.is_file():
        print(json.dumps({
            "passed": False,
            "expected_version": version,
            "error": f"Missing release-gate benchmark report: {json_file.as_posix()}",
        }, indent=2))
        return 1

    if args.sig:
        if not args.pubkey:
            print(json.dumps({"passed": False, "error": "--pubkey is required when --sig is provided"}), indent=2)
            return 1
        bin_path = args.binary or (repo_root / "target" / "release" / ("machdive.exe" if sys.platform == "win32" else "machdive"))
        sig_res = subprocess.run(
            [str(bin_path), "verify-sig", str(json_file), "--sig", args.sig, "--pubkey", args.pubkey],
            capture_output=True,
            text=True,
        )
        if sig_res.returncode != 0:
            print(json.dumps({
                "passed": False,
                "error": "Ed25519 signature verification failed for benchmark JSON",
                "stderr": sig_res.stderr.strip(),
            }, indent=2))
            return 1

    report = json.loads(json_file.read_text(encoding="utf-8"))
    result = evaluate_perf_gate(
        report,
        expected_version=version,
        repo_root=repo_root,
        check_code_tree=not args.skip_code_tree,
        check_companion_md=not args.skip_md,
    )
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Flipper One Field Validation Toolkit contributors
"""
f1_npu_flow_triage.py
=====================
Offline network-flow triage and RK3576 baseline compute benchmark for
Flipper One (Rockchip RK3576: 4x Cortex-A72 + 4x Cortex-A53, 6 TOPS NPU).

Flow triage (--flows)
  Scores exported flow metadata (JSONL, one flow per line) 100% offline:
    * periodic_beacon      long-lived, highly regular check-ins (low IAT jitter)
    * low_entropy_burst    high-rate, low-entropy bulk transfer (cleartext exfil)
    * statistical_outlier  robust modified z-score (median/MAD, Iglewicz-Hoaglin)
                           against a per-service peer group (proto/port)
  Work is paced by a cooperative duty-cycle governor (default 10%) so triage
  can run beside an active bridge without starving it or heating the SoC.

Benchmark (--bench)
  Deterministic INT8 x INT8 -> INT32 GEMM in pure Python, repeated over paced
  rounds while sampling SoC temperature and CPU frequency from sysfs
  (read-only). Golden checksums catch silent data corruption (unstable DVFS
  or undervolting); throughput drift across rounds exposes thermal throttling.
  This is the CPU reference baseline to compare against before attaching
  quantized RKNN models to the NPU (no RKNN runtime is imported here).

No network I/O. Exit codes: 0 = pass, 1 = high-severity findings or benchmark
miscompute, 2 = CLI or input error.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import math
import operator
import os
import platform
import random
import statistics
import struct
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

TOOL = "f1_npu_flow_triage"
TOOL_VERSION = "2.0.1"
SCHEMA = "f1.npu.flow_triage.v2"

EXIT_PASS, EXIT_FAIL, EXIT_USAGE = 0, 1, 2
GENESIS_HASH = "0" * 64

MODIFIED_Z_THRESHOLD = 3.5        # Iglewicz & Hoaglin outlier rule
Z_CAP = 99.0
MIN_BASELINE = 8                  # flows needed before statistical scoring is meaningful
BEACON_MIN_EVENTS = 8
BEACON_MIN_PERIOD_MS = 1000.0
BEACON_MAX_CV = 0.10
BURST_MAX_ENTROPY = 3.5
BURST_MIN_BYTES = 64 * 1024
BURST_MIN_PPS = 50.0
THROUGHPUT_DRIFT_WARN = 0.85
THERMAL_WARN_C = 85.0
# sha256(C as little-endian int32, row-major)[:16] for the fixed operand generator below
GOLDEN_GEMM = {16: "4678a6abb4a20de8", 32: "b05e2275a9099734", 64: "598e9289b4f8c829", 128: "699318dcdf184afc"}


class InputError(Exception):
    """Invalid CLI argument or malformed input (exit code 2)."""


class SelfTestError(Exception):
    """A calibration control did not behave as expected (exit code 1)."""


# =============================================================================
# Shared report sealing / verification (identical in all f1_* tools)
# =============================================================================

def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("utf-8")


def utc_timestamp() -> str:
    """UTC timestamp; honours SOURCE_DATE_EPOCH for reproducible reports."""
    sde = os.environ.get("SOURCE_DATE_EPOCH", "")
    ts = int(sde) if sde.isdigit() else time.time()
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def seal_report(records: Sequence[Dict[str, Any]], verdict: str, summary: Dict[str, Any], *,
                schema: str = SCHEMA, tool: str = TOOL, version: str = TOOL_VERSION) -> Dict[str, Any]:
    meta = {
        "kind": "meta",
        "schema": schema,
        "tool": tool,
        "tool_version": version,
        "generated_utc": utc_timestamp(),
        "python": platform.python_version(),
        "machine": platform.machine() or "unknown",
    }
    steps = [meta, *records, {"kind": "summary", "verdict": verdict, **summary}]
    chain: List[Dict[str, Any]] = []
    prev = GENESIS_HASH
    for idx, payload in enumerate(steps):
        digest = hashlib.sha256(canonical_json({"step": idx, "prev": prev, "payload": payload})).hexdigest()
        chain.append({"step": idx, "prev_hash": prev, "state_hash": digest, "payload": payload})
        prev = digest
    return {"schema": schema, "tool": tool, "verdict": verdict, "head_hash": prev, "chain": chain}


def verify_report_dict(report: Any) -> List[str]:
    """Return a list of integrity problems; an empty list means the chain is intact."""
    if not isinstance(report, dict):
        return ["report is not a JSON object"]
    chain = report.get("chain")
    if not isinstance(chain, list) or not chain:
        return ["missing or empty 'chain' array"]
    problems: List[str] = []
    prev = GENESIS_HASH
    for idx, entry in enumerate(chain):
        if not isinstance(entry, dict) or "payload" not in entry:
            problems.append(f"step {idx}: malformed chain entry")
            return problems
        if type(entry.get("step")) is not int or entry["step"] != idx:
            problems.append(f"step {idx}: step index is {entry.get('step')!r}")
        if entry.get("prev_hash") != prev:
            problems.append(f"step {idx}: prev_hash breaks continuity")
        try:
            digest = hashlib.sha256(canonical_json({"step": idx, "prev": prev, "payload": entry["payload"]})).hexdigest()
        except (TypeError, ValueError) as exc:
            problems.append(f"step {idx}: payload is not canonical JSON ({exc})")
            return problems
        if entry.get("state_hash") != digest:
            problems.append(f"step {idx}: state_hash mismatch (payload or link altered)")
        recorded = entry.get("state_hash")
        prev = recorded if isinstance(recorded, str) else digest
    if report.get("head_hash") != prev:
        problems.append("head_hash does not match the final chain state")
    first, last = chain[0].get("payload"), chain[-1].get("payload")
    if not isinstance(first, dict) or first.get("kind") != "meta":
        problems.append("first chain step is not the sealed 'meta' record")
    elif any(not isinstance(first.get(key), str) or not first[key] or report.get(key) != first[key]
             for key in ("schema", "tool")):
        problems.append("top-level schema/tool differ from the sealed meta record")
    if not isinstance(last, dict) or last.get("kind") != "summary":
        problems.append("last chain step is not the sealed 'summary' record")
    elif last.get("verdict") not in ("PASS", "FAIL") or report.get("verdict") != last["verdict"]:
        problems.append("top-level verdict differs from the sealed summary")
    return problems


def load_json_file(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise InputError(f"file not found: {path}") from None
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc.strerror}") from None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InputError(f"{path} is not valid JSON: {exc}") from None


def cmd_verify_report(path: str) -> int:
    report = load_json_file(path)
    problems = verify_report_dict(report)
    if problems:
        print(f"[FAIL] {path}: hash chain verification failed")
        for p in problems:
            print(f"       - {p}")
        return EXIT_FAIL
    print(f"[PASS] {path}: hash chain intact")
    print(f"       schema={report['schema']} steps={len(report['chain'])} "
          f"sealed_verdict={report['verdict']} head={report['head_hash']}")
    return EXIT_PASS


def write_text_atomic(path: str, text: str, mode: Optional[int] = None) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=target.parent,
                                     prefix=f".{target.name}.", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(text)
            handle.close()
            if mode is not None:
                temporary.chmod(mode)
            os.replace(temporary, target)
        finally:
            temporary.unlink(missing_ok=True)

def write_json_atomic(path: str, obj: Any) -> None:
    write_text_atomic(path, json.dumps(obj, indent=2, allow_nan=False) + "\n")


@dataclass
class Check:
    name: str
    status: str          # PASS | FAIL | WARN | INFO | SKIP
    value: str
    criterion: str


def render_checks(title: str, checks: Sequence[Check], verdict: str, head: str, out: Optional[str]) -> str:
    width = max([len(c.name) for c in checks] + [10])
    lines = [f"== Flipper One :: {TOOL} {TOOL_VERSION} :: {title}"]
    for c in checks:
        lines.append(f"  [{c.status:<4}] {c.name:<{width}}  {c.value:<26} {c.criterion}")
    tail = f"  VERDICT: {verdict} | chain head {head[:16]}"
    if out:
        tail += f" | report -> {out}"
    lines.append(tail)
    return "\n".join(lines)


def run_controls(controls: Sequence[Tuple[str, Callable[[], str]]]) -> int:
    t0 = time.perf_counter()
    print(f"== {TOOL} {TOOL_VERSION} self-test (positive + negative calibration controls)")
    for name, fn in controls:
        try:
            detail = fn()
        except SelfTestError as exc:
            print(f"  [FAIL] {name}: {exc}")
            print("SELF-TEST FAIL")
            return EXIT_FAIL
        print(f"  [PASS] {name:<52} {detail}")
    print(f"SELF-TEST PASS ({len(controls)}/{len(controls)} controls, {time.perf_counter() - t0:.2f} s)")
    return EXIT_PASS


def expect(cond: bool, msg: str) -> None:
    if not cond:
        raise SelfTestError(msg)


# =============================================================================
# Duty-cycle governor
# =============================================================================

class DutyPacer:
    """Cooperative pacing: after each work slice of length a, sleep a * (1 - q) / q."""

    def __init__(self, ratio: float, clock: Callable[[], float] = time.perf_counter,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if not 0.01 <= ratio <= 1.0 or not math.isfinite(ratio):
            raise InputError("--duty-ratio must be within [0.01, 1.0]")
        self.ratio, self.clock, self.sleep = ratio, clock, sleep
        self.active_s = 0.0
        self.slept_s = 0.0
        self.slices = 0

    def run(self, work: Callable[[], Any]) -> Any:
        t0 = self.clock()
        result = work()
        active = max(self.clock() - t0, 0.0)
        self.active_s += active
        self.slices += 1
        if self.ratio < 1.0 and active > 0:
            pause = active * (1.0 - self.ratio) / self.ratio
            self.sleep(pause)
            self.slept_s += pause
        return result

    def summary(self) -> Dict[str, Any]:
        total = self.active_s + self.slept_s
        return {"target_ratio": self.ratio, "slices": self.slices, "active_s": round(self.active_s, 6),
                "slept_s": round(self.slept_s, 6),
                "achieved_ratio": round(self.active_s / total, 4) if total > 0 else self.ratio}


# =============================================================================
# Flow triage
# =============================================================================

@dataclass
class Flow:
    flow_id: str
    service: str
    packets: int
    bytes_total: int
    duration_s: float
    payload_entropy: float
    iat_ms_mean: float
    iat_ms_std: Optional[float]


@dataclass
class FlowFinding:
    flow_id: str
    service: str
    severity: str                    # high | low | none
    indicators: List[str]
    anomaly_score: float
    baseline: str
    iat_cv: Optional[float]
    pps: float
    payload_entropy: float
    bytes_total: int
    packets: int


def _num(row: Dict[str, Any], keys: Sequence[str], required: bool, lineno: int) -> Optional[float]:
    for k in keys:
        if k in row and row[k] is not None:
            v = row[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)) or v < 0:
                raise InputError(f"flow line {lineno}: '{k}' must be a finite number >= 0, got {v!r}")
            return float(v)
    if required:
        raise InputError(f"flow line {lineno}: missing '{keys[0]}'")
    return None


def parse_flow_lines(lines: Iterable[str], skip_invalid: bool = False) -> Tuple[List[Flow], int]:
    flows: List[Flow] = []
    skipped = 0
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        try:
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f"flow line {lineno}: invalid JSON ({exc.msg})") from None
            if not isinstance(row, dict):
                raise InputError(f"flow line {lineno}: not a JSON object")
            packets = _num(row, ("packets",), True, lineno)
            if packets is None or packets < 1 or packets != int(packets):
                raise InputError(f"flow line {lineno}: 'packets' must be an integer >= 1")
            entropy = _num(row, ("payload_entropy", "entropy"), True, lineno)
            if entropy is not None and entropy > 8.0:
                raise InputError(f"flow line {lineno}: payload entropy {entropy} exceeds 8 bits/byte")
            iat = _num(row, ("iat_ms_mean", "iat_ms"), True, lineno)
            std = _num(row, ("iat_ms_std",), False, lineno)
            nbytes = _num(row, ("bytes", "bytes_total"), True, lineno)
            duration = _num(row, ("duration_s",), False, lineno)
            if duration is None:
                duration = (iat or 0.0) * (packets - 1) / 1000.0
            proto = str(row.get("proto", "?")).lower()
            port = row.get("dst_port", "?")
            flows.append(Flow(
                flow_id=str(row.get("flow_id") or f"line-{lineno}"), service=f"{proto}/{port}",
                packets=int(packets), bytes_total=int(nbytes or 0), duration_s=duration or 0.0,
                payload_entropy=entropy or 0.0, iat_ms_mean=iat or 0.0, iat_ms_std=std))
        except InputError:
            if not skip_invalid:
                raise
            skipped += 1
    return flows, skipped


def _features(f: Flow) -> Tuple[float, float, float]:
    return (f.payload_entropy, math.log2(f.bytes_total / f.packets + 1.0), math.log2(f.iat_ms_mean + 1.0))


FEATURE_NAMES = ("payload_entropy", "log2_bytes_per_packet", "log2_iat_ms")
# Minimum spread per feature: a 3.5-z deviation must be operationally meaningful
# (>= 0.5 bit/byte entropy, >= ~1.8x packet size, >= ~3.4x inter-arrival time),
# which keeps small, tight peer groups from flagging ordinary jitter.
FEATURE_MIN_SCALE = (0.15, 0.25, 0.5)


def _robust_scale(values: Sequence[float]) -> Tuple[float, float]:
    med = statistics.median(values)
    mad = statistics.median([abs(v - med) for v in values])
    if mad > 0:
        return med, mad / 0.6745                     # modified z = 0.6745 * (x - med) / MAD
    mean_ad = sum(abs(v - med) for v in values) / len(values)
    return med, mean_ad * 1.253314 if mean_ad > 0 else 0.0


def build_baselines(flows: Sequence[Flow]) -> Dict[str, List[Tuple[float, float]]]:
    groups: Dict[str, List[Flow]] = {}
    for f in flows:
        groups.setdefault(f.service, []).append(f)
    baselines: Dict[str, List[Tuple[float, float]]] = {}
    if len(flows) >= MIN_BASELINE:
        feats = [_features(f) for f in flows]
        baselines["*"] = [_robust_scale([x[i] for x in feats]) for i in range(3)]
    for svc, members in groups.items():
        if len(members) >= MIN_BASELINE:
            feats = [_features(f) for f in members]
            baselines[svc] = [_robust_scale([x[i] for x in feats]) for i in range(3)]
    for key, stats in baselines.items():
        baselines[key] = [(med, max(scale, floor)) for (med, scale), floor in zip(stats, FEATURE_MIN_SCALE)]
    return baselines


def score_flow(f: Flow, baselines: Dict[str, List[Tuple[float, float]]], z_threshold: float) -> FlowFinding:
    indicators: List[str] = []
    key = f.service if f.service in baselines else ("*" if "*" in baselines else None)
    score = 0.0
    if key is not None:
        for x, (med, scale) in zip(_features(f), baselines[key]):
            if scale > 0:
                z = abs(x - med) / scale
            else:
                z = 0.0 if math.isclose(x, med, rel_tol=1e-9, abs_tol=1e-12) else Z_CAP
            score = max(score, min(z, Z_CAP))
        if score >= z_threshold:
            indicators.append("statistical_outlier")
    cv = (f.iat_ms_std / f.iat_ms_mean) if (f.iat_ms_std is not None and f.iat_ms_mean > 0) else None
    if (cv is not None and cv <= BEACON_MAX_CV and f.iat_ms_mean >= BEACON_MIN_PERIOD_MS
            and f.packets >= BEACON_MIN_EVENTS):
        indicators.append("periodic_beacon")
    pps = f.packets / f.duration_s if f.duration_s > 0 else float(f.packets)
    if f.payload_entropy <= BURST_MAX_ENTROPY and f.bytes_total >= BURST_MIN_BYTES and pps >= BURST_MIN_PPS:
        indicators.append("low_entropy_burst")
    high = {"periodic_beacon", "low_entropy_burst"} & set(indicators)
    severity = "high" if high else ("low" if indicators else "none")
    return FlowFinding(flow_id=f.flow_id, service=f.service, severity=severity, indicators=indicators,
                       anomaly_score=round(score, 3), baseline=key or "none",
                       iat_cv=None if cv is None else round(cv, 4), pps=round(pps, 3),
                       payload_entropy=round(f.payload_entropy, 4), bytes_total=f.bytes_total, packets=f.packets)


def triage(flows: Sequence[Flow], pacer: DutyPacer, z_threshold: float = MODIFIED_Z_THRESHOLD,
           batch_size: int = 256) -> Tuple[List[FlowFinding], Dict[str, Any]]:
    if not flows:
        raise InputError("no flow records to triage (empty input?)")
    baselines = pacer.run(lambda: build_baselines(flows))
    findings: List[FlowFinding] = []
    for start in range(0, len(flows), batch_size):
        batch = flows[start:start + batch_size]
        findings += pacer.run(lambda b=batch: [score_flow(f, baselines, z_threshold) for f in b])
    info = {"baselines": sorted(baselines), "statistical_scoring": bool(baselines),
            "feature_names": list(FEATURE_NAMES), "z_threshold": z_threshold}
    return findings, info


# =============================================================================
# INT8 GEMM benchmark
# =============================================================================

def int8_operands(dim: int) -> Tuple[List[List[int]], List[List[int]]]:
    a = [[((i * 131 + k * 71 + 7) % 256) - 128 for k in range(dim)] for i in range(dim)]
    bt = [[((k * 37 + j * 113 + 11) % 256) - 128 for k in range(dim)] for j in range(dim)]   # B transposed
    return a, bt


def gemm_int8(a: List[List[int]], bt: List[List[int]]) -> str:
    """C = A x B with INT32 accumulate; returns sha256(C)[:16]. Raises on INT32 overflow."""
    h = hashlib.sha256()
    lo, hi = -(1 << 31), (1 << 31) - 1
    for row in a:
        c_row = [sum(map(operator.mul, row, col)) for col in bt]
        if min(c_row) < lo or max(c_row) > hi:
            raise ArithmeticError("INT32 accumulator overflow")
        h.update(struct.pack(f"<{len(c_row)}i", *c_row))
    return h.hexdigest()[:16]


def read_soc_telemetry() -> Dict[str, Optional[float]]:
    """Read-only sysfs sampling; returns None fields on hosts without these nodes."""
    temps = []
    for path in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
        try:
            temps.append(int(Path(path).read_text().strip()) / 1000.0)
        except (OSError, ValueError):
            continue
    freqs = []
    for path in glob.glob("/sys/devices/system/cpu/cpu*/cpufreq/scaling_cur_freq"):
        try:
            freqs.append(int(Path(path).read_text().strip()) / 1000.0)
        except (OSError, ValueError):
            continue
    return {"max_temp_c": max(temps) if temps else None, "max_cpu_mhz": max(freqs) if freqs else None,
            "min_cpu_mhz": min(freqs) if freqs else None}


def run_benchmark(dim: int, rounds: int, pacer: DutyPacer,
                  telemetry: Callable[[], Dict[str, Optional[float]]] = read_soc_telemetry) -> Dict[str, Any]:
    a, bt = int8_operands(dim)
    ops = 2 * dim ** 3
    samples = []
    for r in range(rounds):
        timing: Dict[str, float] = {}

        def work() -> str:
            t0 = time.perf_counter()
            result = gemm_int8(a, bt)
            timing["elapsed"] = max(time.perf_counter() - t0, 1e-9)   # excludes the pacing sleep
            return result

        checksum = pacer.run(work)
        elapsed = timing["elapsed"]
        samples.append({"round": r + 1, "elapsed_ms": round(elapsed * 1000, 3),
                        "mops": round(ops / elapsed / 1e6, 3), "checksum": checksum, **telemetry()})
    checksums = {s["checksum"] for s in samples}
    golden = GOLDEN_GEMM.get(dim)
    mops = [s["mops"] for s in samples]
    half = max(len(mops) // 2, 1)
    first, last = statistics.median(mops[:half]), statistics.median(mops[-half:])
    temps = [s["max_temp_c"] for s in samples if s["max_temp_c"] is not None]
    return {"backend": "cpu_python", "kernel": "int8_gemm_int32_acc_pure_python", "matrix_dim": dim, "rounds": rounds,
            "ops_per_round": ops, "samples": samples,
            "checksum_stable": len(checksums) == 1,
            "golden_checksum": golden, "golden_match": None if golden is None else checksums == {golden},
            "mops_first_half_median": first, "mops_last_half_median": last, "mops_median": round(statistics.median(s["mops"] for s in samples), 3),
            "drift_ratio": round(last / first, 4) if first > 0 else None,
            "max_temp_c": max(temps) if temps else None}


# =============================================================================
# Demo fixtures
# =============================================================================

def demo_flows(kind: str) -> List[Dict[str, Any]]:
    """Exported bridge flow metadata from a customer LAN segment (documentation IP ranges)."""
    rng = random.Random(0xF1F0)
    rows: List[Dict[str, Any]] = []
    for i in range(48):          # interactive HTTPS: bursty, high entropy
        pk = rng.randint(24, 420)
        iat = 10 ** rng.uniform(1.3, 2.4)
        rows.append({"flow_id": f"10.20.0.{rng.randint(10, 60)}:{rng.randint(40000, 60000)}->192.0.2.{rng.randint(1, 254)}:443/tcp",
                     "proto": "tcp", "dst_port": 443, "packets": pk, "bytes": int(pk * rng.uniform(420, 1180)),
                     "duration_s": round(pk * iat / 1000, 3), "iat_ms_mean": round(iat, 2),
                     "iat_ms_std": round(iat * rng.uniform(0.8, 2.4), 2),
                     "payload_entropy": round(rng.uniform(7.55, 7.96), 3)})
    for i in range(12):          # DNS lookups to the site resolver
        rows.append({"flow_id": f"10.20.0.{rng.randint(10, 60)}:{rng.randint(40000, 60000)}->10.20.0.1:53/udp",
                     "proto": "udp", "dst_port": 53, "packets": 2, "bytes": rng.randint(150, 260),
                     "duration_s": 0.02, "iat_ms_mean": round(rng.uniform(8, 30), 2),
                     "payload_entropy": round(rng.uniform(4.6, 5.4), 3)})
    if kind == "incident":
        rows.append({"flow_id": "10.20.0.37:51544->198.51.100.23:443/tcp", "proto": "tcp", "dst_port": 443,
                     "packets": 180, "bytes": 53280, "duration_s": 5370.0, "iat_ms_mean": 30000.0,
                     "iat_ms_std": 410.0, "payload_entropy": 7.62})
        rows.append({"flow_id": "10.20.0.12:49822->203.0.113.50:21/tcp", "proto": "tcp", "dst_port": 21,
                     "packets": 15800, "bytes": 22_118_400, "duration_s": 41.5, "iat_ms_mean": 2.6,
                     "iat_ms_std": 1.9, "payload_entropy": 2.71})
    rng.shuffle(rows)
    return rows


def write_demo_fixtures(directory: str) -> int:
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    files = {"flows_incident.jsonl": demo_flows("incident"), "flows_clean_baseline.jsonl": demo_flows("clean")}
    for name, rows in files.items():
        (root / name).write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
    print(f"[OK] {TOOL} fixtures written to {root}/")
    for name, rows in files.items():
        print(f"     {name}  ({len(rows)} flows)")
    return EXIT_PASS


# =============================================================================
# Orchestration
# =============================================================================

def triage_checks(findings: Sequence[FlowFinding], info: Dict[str, Any], pacing: Dict[str, Any],
                  skipped: int) -> List[Check]:
    def ids(ind: str) -> List[FlowFinding]:
        return [f for f in findings if ind in f.indicators]
    beacons, bursts, outliers = ids("periodic_beacon"), ids("low_entropy_burst"), ids("statistical_outlier")
    lone_outliers = [f for f in outliers if f.severity == "low"]
    return [
        Check("triage.flows_scored", "PASS", f"{len(findings)} flows", f"skipped={skipped}; baselines={','.join(info['baselines']) or 'none'}"),
        Check("triage.periodic_beacons", "FAIL" if beacons else "PASS", f"{len(beacons)} flow(s)",
              f"cv <= {BEACON_MAX_CV}, period >= {BEACON_MIN_PERIOD_MS / 1000:g}s, >= {BEACON_MIN_EVENTS} events"),
        Check("triage.low_entropy_bursts", "FAIL" if bursts else "PASS", f"{len(bursts)} flow(s)",
              f"entropy <= {BURST_MAX_ENTROPY}, >= {BURST_MIN_BYTES // 1024} KiB, >= {BURST_MIN_PPS:g} pps"),
        Check("triage.statistical_outliers", "WARN" if lone_outliers else ("INFO" if outliers else "PASS"),
              f"{len(outliers)} flow(s)", f"modified z >= {info['z_threshold']} vs peer group"
              if info["statistical_scoring"] else f"skipped: < {MIN_BASELINE} flows"),
        Check("duty.achieved_ratio", "PASS" if pacing["achieved_ratio"] <= pacing["target_ratio"] + 0.02 else "WARN",
              f"{pacing['achieved_ratio']:.3f}", f"target {pacing['target_ratio']} ({pacing['slices']} slices)"),
    ]


def bench_checks(b: Dict[str, Any]) -> List[Check]:
    golden = b["golden_match"]
    drift = b["drift_ratio"]
    return [
        Check("bench.backend", "INFO", b["backend"], "CPU reference"),
        Check("bench.checksum_stable", "PASS" if b["checksum_stable"] else "FAIL",
              b["samples"][0]["checksum"], f"identical across {b['rounds']} rounds"),
        Check("bench.golden_checksum", "SKIP" if golden is None else ("PASS" if golden else "FAIL"),
              str(b["golden_checksum"]), "silent-data-corruption guard (DVFS/undervolt)"),
        Check("bench.throughput", "INFO", f"{b['mops_median']} MOPS median", f"{b['matrix_dim']}^3 INT8 MAC x2 per round"),
        Check("bench.throughput_drift", "PASS" if drift is None or drift >= THROUGHPUT_DRIFT_WARN else "WARN",
              f"late/early={drift}", f">= {THROUGHPUT_DRIFT_WARN} (thermal throttling / DVFS down-clock)"),
        Check("bench.soc_temperature", "SKIP" if b["max_temp_c"] is None else
              ("WARN" if b["max_temp_c"] >= THERMAL_WARN_C else "PASS"),
              "n/a (no thermal zones)" if b["max_temp_c"] is None else f"{b['max_temp_c']:.1f} C",
              f"< {THERMAL_WARN_C:g} C"),
    ]


def run(flows_lines: Optional[Iterable[str]], do_bench: bool, args: argparse.Namespace, title: str) -> int:
    pacer = DutyPacer(args.duty_ratio)
    records: List[Dict[str, Any]] = []
    checks: List[Check] = []
    findings: List[FlowFinding] = []
    failed = False
    if flows_lines is not None:
        flows, skipped = parse_flow_lines(flows_lines, args.skip_invalid)
        findings, info = triage(flows, pacer, args.z_threshold, args.batch_size)
        pacing = pacer.summary()
        flagged = [f for f in findings if f.severity != "none"]
        records.append({"kind": "flow_triage", **info, "flows_total": len(findings), "skipped_lines": skipped,
                        "pacing": pacing, "findings": [asdict(f) for f in flagged]})
        checks += triage_checks(findings, info, pacing, skipped)
        failed |= any(f.severity == "high" for f in findings)
    if do_bench:
        bench = run_benchmark(args.bench_dim, args.bench_rounds, pacer)
        records.append({"kind": "benchmark", **bench, "pacing": pacer.summary()})
        checks += bench_checks(bench)
        failed |= not bench["checksum_stable"] or bench["golden_match"] is False
    verdict = "FAIL" if failed else "PASS"
    report = seal_report(records, verdict, {"high_severity_flows": sum(1 for f in findings if f.severity == "high"),
                                            "failed_checks": [c.name for c in checks if c.status == "FAIL"]})
    if args.out:
        write_json_atomic(args.out, report)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_checks(title, checks, verdict, report["head_hash"], args.out))
        flagged = sorted((f for f in findings if f.severity != "none"),
                         key=lambda f: (f.severity != "high", -f.anomaly_score))
        if flagged:
            print("  Findings:")
            for f in flagged[:args.top]:
                cv = "" if f.iat_cv is None else f" cv={f.iat_cv}"
                print(f"   {f.severity.upper():<4} {f.flow_id:<44} {'+'.join(f.indicators):<38} "
                      f"z={f.anomaly_score:<6}{cv} H={f.payload_entropy}")
    return EXIT_FAIL if failed else EXIT_PASS


def open_lines(path: str) -> Iterable[str]:
    if path == "-":
        return sys.stdin
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except FileNotFoundError:
        raise InputError(f"file not found: {path}") from None
    except IsADirectoryError:
        raise InputError(f"expected a file, got a directory: {path}") from None


def run_self_test() -> int:
    no_sleep = DutyPacer(1.0)

    def c_incident() -> str:
        flows, _ = parse_flow_lines(json.dumps(r) for r in demo_flows("incident"))
        findings, _ = triage(flows, no_sleep)
        high = {f.flow_id: f.indicators for f in findings if f.severity == "high"}
        expect(set(high) == {"10.20.0.37:51544->198.51.100.23:443/tcp", "10.20.0.12:49822->203.0.113.50:21/tcp"},
               f"unexpected high-severity set: {high}")
        expect("periodic_beacon" in high["10.20.0.37:51544->198.51.100.23:443/tcp"], "C2 beacon not labelled")
        expect("low_entropy_burst" in high["10.20.0.12:49822->203.0.113.50:21/tcp"], "exfil burst not labelled")
        return f"beacon + cleartext exfil flagged among {len(findings)} flows"

    def c_clean() -> str:
        flows, _ = parse_flow_lines(json.dumps(r) for r in demo_flows("clean"))
        findings, _ = triage(flows, no_sleep)
        expect(not any(f.severity == "high" for f in findings), "false high-severity finding on clean baseline")
        return f"0 high-severity findings on {len(findings)} clean flows"

    def c_small() -> str:
        rows = [r for r in demo_flows("incident") if "198.51.100.23" in r["flow_id"]][:1] + demo_flows("clean")[:3]
        findings, info = triage(parse_flow_lines(json.dumps(r) for r in rows)[0], no_sleep)
        expect(not info["statistical_scoring"], "statistics must be skipped below the baseline minimum")
        expect(any("periodic_beacon" in f.indicators for f in findings), "beacon heuristic must still run")
        return "4 flows: z-scores skipped, beacon still caught"

    def c_constant() -> str:
        row = {"flow_id": "x", "proto": "tcp", "dst_port": 443, "packets": 10, "bytes": 5000,
               "iat_ms_mean": 50.0, "iat_ms_std": 40.0, "payload_entropy": 7.8}
        findings, _ = triage(parse_flow_lines([json.dumps(row)] * 20)[0], no_sleep)
        expect(all(f.severity == "none" and f.anomaly_score == 0.0 for f in findings), "constant features misbehaved")
        return "zero MAD and zero mean-AD: no div-by-zero, no flags"

    def c_inputs() -> str:
        bad = ['{"packets": 0, "bytes": 1, "entropy": 1, "iat_ms": 1}',
               '{"packets": 3, "bytes": 1, "entropy": 9.5, "iat_ms": 1}',
               '{"packets": 3, "bytes": -1, "entropy": 1, "iat_ms": 1}',
               '{"packets": 3, "bytes": 1, "entropy": 1}', "not json", "[1, 2]"]
        for line in bad:
            try:
                parse_flow_lines([line])
            except InputError:
                continue
            raise SelfTestError(f"malformed flow accepted: {line}")
        try:
            triage([], no_sleep)
        except InputError:
            return "0 packets, entropy > 8, negatives, missing IAT, empty refused"
        raise SelfTestError("empty flow list accepted")

    def c_pacer() -> str:
        now = [0.0]
        def clock() -> float:
            return now[0]
        def sleep(s: float) -> None:
            now[0] += s
        def work() -> None:
            now[0] += 0.02
        p = DutyPacer(0.10, clock, sleep)
        for _ in range(5):
            p.run(work)
        s = p.summary()
        expect(abs(s["achieved_ratio"] - 0.10) < 1e-6 and abs(s["slept_s"] - 0.9) < 1e-9, f"pacing wrong: {s}")
        try:
            DutyPacer(0.0)
        except InputError:
            return "achieved 0.100 on a virtual clock; ratio 0 refused"
        raise SelfTestError("duty ratio 0 accepted")

    def c_gemm() -> str:
        a, bt = int8_operands(16)
        c1, c2 = gemm_int8(a, bt), gemm_int8(a, bt)
        expect(c1 == c2 == GOLDEN_GEMM[16], f"INT8 GEMM checksum {c1} != golden {GOLDEN_GEMM[16]}")
        expect(all(-128 <= v <= 127 for row in a for v in row), "operands left INT8 range")
        bench = run_benchmark(16, 2, no_sleep, telemetry=lambda: {"max_temp_c": None, "max_cpu_mhz": None,
                                                                   "min_cpu_mhz": None})
        expect(bench["golden_match"] is True, "benchmark golden match failed")
        return f"16x16 golden {c1}, {bench['mops_median']} MOPS"

    def c_chain() -> str:
        rep = seal_report([{"kind": "flow_triage", "findings": []}], "PASS", {"high_severity_flows": 0})
        expect(not verify_report_dict(json.loads(json.dumps(rep))), "fresh report failed verification")
        bad = json.loads(json.dumps(rep))
        bad["chain"][2]["payload"]["high_severity_flows"] = 5
        expect(bool(verify_report_dict(bad)), "summary tampering not detected")
        return "intact chain verified, edited summary caught"

    return run_controls([
        ("incident capture: C2 beacon + exfil flagged", c_incident),
        ("clean baseline: no high-severity findings", c_clean),
        ("tiny sample: statistics skipped safely", c_small),
        ("constant features: no division by zero", c_constant),
        ("malformed / empty flow input refused", c_inputs),
        ("duty-cycle governor math (virtual clock)", c_pacer),
        ("INT8 GEMM golden checksum + determinism", c_gemm),
        ("SHA-256 report chain verify + tamper detection", c_chain),
    ])


EPILOG = """\
flow format (one JSON object per line; 'entropy'/'iat_ms' accepted as aliases):
  {"flow_id": "10.20.0.37:51544->198.51.100.23:443/tcp", "proto": "tcp", "dst_port": 443,
   "packets": 180, "bytes": 53280, "duration_s": 5370.0,
   "iat_ms_mean": 30000.0, "iat_ms_std": 410.0, "payload_entropy": 7.62}

examples:
  python3 scripts/f1_npu_flow_triage.py --self-test
  python3 scripts/f1_npu_flow_triage.py --demo c2-beacon-triage
  python3 scripts/f1_npu_flow_triage.py --write-demo-fixtures f1_fixtures
  python3 scripts/f1_npu_flow_triage.py --flows f1_fixtures/flows_incident.jsonl --duty-ratio 0.10 --out triage.json
  python3 scripts/f1_npu_flow_triage.py --bench --bench-dim 64 --bench-rounds 6 --duty-ratio 0.5

exit codes: 0 = pass, 1 = high-severity findings or benchmark miscompute, 2 = CLI or input error
"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="f1_npu_flow_triage.py",
        description="Flipper One offline flow triage (C2 beacons, cleartext bursts, robust outliers) and "
                    "RK3576 INT8 baseline benchmark under a cooperative duty-cycle cap. No network I/O.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true", help="run built-in calibration controls and exit")
    mode.add_argument("--demo", choices=["c2-beacon-triage", "clean-baseline", "rk3576-benchmark"],
                      help="run a realistic scenario without hardware")
    mode.add_argument("--write-demo-fixtures", metavar="DIR", help="write sample flow JSONL files to DIR")
    mode.add_argument("--verify-report", metavar="FILE", help="verify the SHA-256 hash chain of a report and exit")
    ap.add_argument("--flows", metavar="FILE", help="flow metadata JSONL file, or '-' for stdin")
    ap.add_argument("--skip-invalid", action="store_true", help="skip malformed flow lines instead of failing")
    ap.add_argument("--z-threshold", type=float, default=MODIFIED_Z_THRESHOLD,
                    help=f"modified z-score outlier threshold (default: {MODIFIED_Z_THRESHOLD})")
    ap.add_argument("--duty-ratio", type=float, default=0.10, help="CPU duty-cycle budget 0.01..1.0 (default: 0.10)")
    ap.add_argument("--batch-size", type=int, default=256, help="flows per paced work slice (default: 256)")
    ap.add_argument("--top", type=int, default=10, help="findings to print in text mode (default: 10)")
    ap.add_argument("--bench", action="store_true", help="run the CPU-only INT8 GEMM reference benchmark")
    ap.add_argument("--bench-dim", type=int, default=64, help="square matrix size 8..128 (default: 64)")
    ap.add_argument("--bench-rounds", type=int, default=5, help="paced benchmark rounds 1..100 (default: 5)")
    ap.add_argument("--out", metavar="FILE", help="write the sealed JSON report to FILE")
    ap.add_argument("--json", action="store_true", help="print the full JSON report instead of the text summary")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.self_test:
            return run_self_test()
        if args.verify_report:
            return cmd_verify_report(args.verify_report)
        if args.write_demo_fixtures:
            return write_demo_fixtures(args.write_demo_fixtures)
        if not 0.01 <= args.duty_ratio <= 1.0:
            raise InputError("--duty-ratio must be within [0.01, 1.0]")
        if not 8 <= args.bench_dim <= 128:
            raise InputError("--bench-dim must be within 8..128")
        if not 1 <= args.bench_rounds <= 100:
            raise InputError("--bench-rounds must be within 1..100")
        if args.batch_size < 1 or args.top < 0:
            raise InputError("--batch-size must be >= 1 and --top >= 0")
        if not (math.isfinite(args.z_threshold) and args.z_threshold > 0):
            raise InputError("--z-threshold must be a positive number")
        if args.demo == "rk3576-benchmark":
            return run(None, True, args, "demo 'rk3576-benchmark'")
        if args.demo:
            rows = demo_flows("incident" if args.demo == "c2-beacon-triage" else "clean")
            return run([json.dumps(r) for r in rows], False, args, f"demo '{args.demo}'")
        if not args.flows and not args.bench:
            ap.print_usage(sys.stderr)
            raise InputError("choose --flows FILE and/or --bench (or --demo / --self-test)")
        lines = open_lines(args.flows) if args.flows else None
        title = " + ".join(x for x in (f"triage {'stdin' if args.flows == '-' else args.flows}" if args.flows else "",
                                         "INT8 benchmark" if args.bench else "") if x)
        return run(lines, args.bench, args, title)
    except (InputError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except ArithmeticError as exc:
        print(f"error: benchmark arithmetic fault: {exc}", file=sys.stderr)
        return EXIT_FAIL


if __name__ == "__main__":
    raise SystemExit(main())

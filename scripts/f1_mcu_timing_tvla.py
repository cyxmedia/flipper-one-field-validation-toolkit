#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Flipper One Field Validation Toolkit contributors
"""
f1_mcu_timing_tvla.py
=====================
Constant-time execution auditor (non-specific fixed-vs-random TVLA, Welch's
t-test per ISO/IEC 17825) and cold-boot RNG seed auditor for Flipper One's
RP2350B MCU (GPIO trigger + cycle counter, results streamed as JSONL over UART).

TVLA (--traces)
  * Streaming, O(1)-memory Welford accumulators per class; reads a file or
    stdin ('-') so it can sit directly behind the MCU UART.
  * Welch's t, Welch-Satterthwaite degrees of freedom, and a replication
    check on two interleaved halves (a leak is "replicated" when both halves
    exceed the threshold with the same sign).
  * Verdict: |t| <= 4.5 -> PASS (no evidence of leakage), |t| > 4.5 -> FAIL.

Cold-boot seed audit (--seeds)
  * Exact duplicates, minimum pairwise Hamming distance, monobit balance, and
    bit positions stuck across all boots.

Exit codes: 0 = pass, 1 = leakage / weak seeds detected, 2 = CLI or input error.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import itertools
import json
import math
import os
import platform
import random
import statistics
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

TOOL = "f1_mcu_timing_tvla"
TOOL_VERSION = "2.0.1"
SCHEMA = "f1.mcu.tvla.v2"

EXIT_PASS, EXIT_FAIL, EXIT_USAGE = 0, 1, 2
GENESIS_HASH = "0" * 64

ISO_17825_T_THRESHOLD = 4.5
T_SATURATED = 1e9                 # reported when both classes have zero variance but different means
HARD_MIN_PER_CLASS = 10
DEFAULT_MIN_PER_CLASS = 100
CLASS_ALIASES = {"fixed": "fixed", "f": "fixed", "0": "fixed", "random": "random", "r": "random", "1": "random"}
VALUE_KEYS = ("cycles", "ns", "ticks")

SEED_MIN_BYTES = 8
SEED_MIN_BOOTS = 16
STUCK_BIT_MIN_BOOTS = 20          # P(random bit constant over 20 boots) = 2^-19 per position
MIN_HAMMING_FRACTION = 0.25       # pairwise distance below 25% of bits => correlated seeds
MONOBIT_Z_MAX = 4.5
ALL_PAIRS_LIMIT = 512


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


def seal_report(records: Sequence[Dict[str, Any]], verdict: str, summary: Dict[str, Any]) -> Dict[str, Any]:
    meta = {
        "kind": "meta",
        "schema": SCHEMA,
        "tool": TOOL,
        "tool_version": TOOL_VERSION,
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
    return {"schema": SCHEMA, "tool": TOOL, "verdict": verdict, "head_hash": prev, "chain": chain}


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


def hash_drbg(seed: bytes, n: int) -> bytes:
    """Deterministic SHA-256 counter-mode byte stream for fixtures (not for keys)."""
    out = bytearray()
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(seed + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(out[:n])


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
# TVLA: Welford + Welch
# =============================================================================

class WelfordAccumulator:
    """Numerically stable single-pass mean / sample variance (no catastrophic cancellation)."""

    __slots__ = ("n", "mean", "m2", "min", "max")

    def __init__(self) -> None:
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min = math.inf
        self.max = -math.inf

    def add(self, value: float) -> None:
        self.n += 1
        delta = value - self.mean
        self.mean += delta / self.n
        self.m2 += delta * (value - self.mean)
        self.min = min(self.min, value)
        self.max = max(self.max, value)

    @property
    def variance(self) -> float:
        return max(self.m2, 0.0) / (self.n - 1) if self.n >= 2 else 0.0


def welch_t(a: WelfordAccumulator, b: WelfordAccumulator) -> Tuple[float, Optional[float], bool]:
    """Return (t, degrees_of_freedom, saturated). Safe for zero variance and tiny samples."""
    if a.n < 2 or b.n < 2:
        return 0.0, None, False
    va, vb = a.variance / a.n, b.variance / b.n
    se2 = va + vb
    diff = a.mean - b.mean
    if se2 <= 0.0 or not math.isfinite(se2):
        if diff == 0.0:
            return 0.0, None, False
        return math.copysign(T_SATURATED, diff), None, True
    t = diff / math.sqrt(se2)
    denom = (va * va) / (a.n - 1) + (vb * vb) / (b.n - 1)
    dof = (se2 * se2) / denom if denom > 0 else None
    return t, dof, False


@dataclass
class TraceSet:
    fixed: WelfordAccumulator = field(default_factory=WelfordAccumulator)
    random: WelfordAccumulator = field(default_factory=WelfordAccumulator)
    halves: Dict[str, List[WelfordAccumulator]] = field(default_factory=lambda: {
        "fixed": [WelfordAccumulator(), WelfordAccumulator()],
        "random": [WelfordAccumulator(), WelfordAccumulator()]})
    unit: Optional[str] = None
    lines_total: int = 0
    lines_skipped: int = 0
    clipped: int = 0

    def add(self, cls: str, value: float) -> None:
        acc = self.fixed if cls == "fixed" else self.random
        self.halves[cls][acc.n % 2].add(value)
        acc.add(value)


def parse_traces(lines: Iterable[str], value_key: Optional[str] = None, skip_invalid: bool = False,
                 clip_above: Optional[float] = None) -> TraceSet:
    ts = TraceSet()
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        ts.lines_total += 1
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("line is not a JSON object")
            cls = CLASS_ALIASES.get(str(row.get("class", "")).strip().lower())
            if cls is None:
                raise ValueError(f"'class' must be fixed/random, got {row.get('class')!r}")
            key = value_key or next((k for k in VALUE_KEYS if k in row), None)
            if key is None or key not in row:
                raise ValueError(f"no timing value (expected one of {', '.join(VALUE_KEYS)})")
            value = row[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"'{key}' must be a number, got {value!r}")
            value = float(value)
            if not math.isfinite(value) or value < 0:
                raise ValueError(f"'{key}' must be finite and >= 0, got {value!r}")
            if ts.unit is None:
                ts.unit = key
            elif key != ts.unit:
                raise ValueError(f"mixed units: '{key}' after '{ts.unit}'")
        except ValueError as exc:   # json.JSONDecodeError is a ValueError subclass
            if skip_invalid:
                ts.lines_skipped += 1
                continue
            raise InputError(f"trace line {lineno}: {exc} (use --skip-invalid to ignore UART noise)") from None
        if clip_above is not None and value > clip_above:
            ts.clipped += 1
            continue
        ts.add(cls, value)
    return ts


@dataclass
class TvlaVerdict:
    unit: str
    n_fixed: int
    n_random: int
    mean_fixed: float
    mean_random: float
    std_fixed: float
    std_random: float
    mean_delta: float
    welch_t: float
    welch_t_abs: float
    welch_dof: Optional[float]
    t_saturated: bool
    t_half_a: float
    t_half_b: float
    leak_replicated: bool
    threshold: float
    lines_skipped: int
    clipped_outliers: int
    constant_time_pass: bool
    checks: List[Dict[str, str]] = field(default_factory=list)


def compute_tvla(ts: TraceSet, threshold: float = ISO_17825_T_THRESHOLD,
                 min_per_class: int = DEFAULT_MIN_PER_CLASS) -> TvlaVerdict:
    if ts.fixed.n == 0 and ts.random.n == 0:
        raise InputError("no timing samples found (empty input?)")
    if ts.fixed.n < min_per_class or ts.random.n < min_per_class:
        raise InputError(f"underpowered acquisition: fixed={ts.fixed.n}, random={ts.random.n}; "
                         f"need >= {min_per_class} per class (--min-samples)")
    t, dof, saturated = welch_t(ts.fixed, ts.random)
    ta, _, _ = welch_t(ts.halves["fixed"][0], ts.halves["random"][0])
    tb, _, _ = welch_t(ts.halves["fixed"][1], ts.halves["random"][1])
    replicated = abs(ta) > threshold and abs(tb) > threshold and (ta > 0) == (tb > 0)
    passed = abs(t) <= threshold
    unit = ts.unit or "value"
    checks = [
        Check("tvla.welch_t", "PASS" if passed else "FAIL", f"|t|={abs(t):.2f}", f"<= {threshold} (ISO/IEC 17825)"),
        Check("tvla.replication", "FAIL" if replicated else ("WARN" if not passed else "PASS"),
              f"halves t={ta:+.2f}/{tb:+.2f}", "leak must replicate in both halves to be confirmed"),
        Check("tvla.mean_delta", "INFO", f"{ts.fixed.mean - ts.random.mean:+.2f} {unit}",
              f"fixed {ts.fixed.mean:.1f} vs random {ts.random.mean:.1f}"),
        Check("tvla.samples", "PASS", f"{ts.fixed.n}+{ts.random.n}",
              f">= {min_per_class}/class; skipped={ts.lines_skipped} clipped={ts.clipped}"),
    ]
    return TvlaVerdict(
        unit=unit, n_fixed=ts.fixed.n, n_random=ts.random.n,
        mean_fixed=round(ts.fixed.mean, 4), mean_random=round(ts.random.mean, 4),
        std_fixed=round(math.sqrt(ts.fixed.variance), 4), std_random=round(math.sqrt(ts.random.variance), 4),
        mean_delta=round(ts.fixed.mean - ts.random.mean, 4),
        welch_t=round(t, 4), welch_t_abs=round(abs(t), 4),
        welch_dof=None if dof is None else round(dof, 1), t_saturated=saturated,
        t_half_a=round(ta, 4), t_half_b=round(tb, 4), leak_replicated=replicated,
        threshold=threshold, lines_skipped=ts.lines_skipped, clipped_outliers=ts.clipped,
        constant_time_pass=passed, checks=[asdict(c) for c in checks])


def compute_welch_tvla(fixed_samples: Iterable[float], random_samples: Iterable[float],
                       threshold: float = ISO_17825_T_THRESHOLD, min_per_class: int = HARD_MIN_PER_CLASS) -> TvlaVerdict:
    """Convenience wrapper over in-memory lists (kept for API compatibility)."""
    ts = TraceSet(unit="value")
    for cls, seq in (("fixed", fixed_samples), ("random", random_samples)):
        for x in seq:
            ts.add(cls, float(x))
    return compute_tvla(ts, threshold, min_per_class)


# =============================================================================
# Cold-boot seed audit
# =============================================================================

@dataclass
class ColdBootVerdict:
    boot_cycles: int
    seed_bytes: int
    unique_seeds: int
    duplicate_seeds: int
    min_hamming_bits: int
    min_hamming_limit: int
    pairs_compared: int
    aggregate_ones_ratio: float
    monobit_z: float
    stuck_bit_count: int
    stuck_bit_positions: List[int]
    passed: bool
    checks: List[Dict[str, str]] = field(default_factory=list)


def parse_seed_lines(lines: Iterable[str]) -> List[bytes]:
    seeds: List[bytes] = []
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        text = line
        if line.startswith("{"):
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise InputError(f"seed line {lineno}: invalid JSON ({exc.msg})") from None
            text = str(row.get("seed", "")) if isinstance(row, dict) else ""
        text = text.strip().replace(" ", "").replace(":", "")
        if text[:2].lower() == "0x":
            text = text[2:]
        if not text:
            raise InputError(f"seed line {lineno}: empty seed")
        if len(text) % 2:
            raise InputError(f"seed line {lineno}: odd number of hex digits ({len(text)})")
        try:
            seeds.append(bytes.fromhex(text))
        except ValueError:
            raise InputError(f"seed line {lineno}: invalid hexadecimal") from None
    return seeds


def evaluate_cold_boot_seeds(seeds: Sequence[bytes], min_boots: int = SEED_MIN_BOOTS) -> ColdBootVerdict:
    if len(seeds) < min_boots:
        raise InputError(f"{len(seeds)} boot seeds supplied; need >= {min_boots} reset cycles (--min-boots)")
    lengths = {len(s) for s in seeds}
    if len(lengths) != 1:
        raise InputError(f"inconsistent seed lengths across boots: {sorted(lengths)} bytes")
    nbytes = lengths.pop()
    if nbytes < SEED_MIN_BYTES:
        raise InputError(f"seeds are {nbytes} bytes; need >= {SEED_MIN_BYTES} to audit")
    nbits = nbytes * 8
    ints = [int.from_bytes(s, "big") for s in seeds]
    unique = len(set(ints))

    if len(ints) <= ALL_PAIRS_LIMIT:
        pairs = itertools.combinations(range(len(ints)), 2)
    else:
        pairs = ((i, i + 1) for i in range(len(ints) - 1))
    min_hd, compared = nbits, 0
    for i, j in pairs:
        compared += 1
        min_hd = min(min_hd, bin(ints[i] ^ ints[j]).count("1"))
    hd_limit = math.ceil(MIN_HAMMING_FRACTION * nbits)

    total_bits = nbits * len(ints)
    ones = sum(bin(v).count("1") for v in ints)
    z = (ones - total_bits / 2) / math.sqrt(total_bits / 4)

    stuck: List[int] = []
    if len(ints) >= STUCK_BIT_MIN_BOOTS:
        all_and = all_or = ints[0]
        for v in ints[1:]:
            all_and &= v
            all_or |= v
        mask = (1 << nbits) - 1
        constant = all_and | (~all_or & mask)        # bits always 1 or always 0
        stuck = [nbits - 1 - b for b in range(nbits) if constant >> b & 1]   # MSB-first bit index
        stuck.sort()

    checks = [
        Check("seed.collisions", "PASS" if unique == len(ints) else "FAIL",
              f"{len(ints) - unique} duplicate(s)", f"0 across {len(ints)} boots"),
        Check("seed.min_hamming", "PASS" if min_hd >= hd_limit else "FAIL",
              f"{min_hd}/{nbits} bits", f">= {hd_limit} ({compared} pairs)"),
        Check("seed.monobit", "PASS" if abs(z) <= MONOBIT_Z_MAX else "FAIL",
              f"ones={ones / total_bits:.4f} z={z:+.2f}", f"|z| <= {MONOBIT_Z_MAX}"),
        Check("seed.stuck_bits", ("PASS" if not stuck else "FAIL") if len(ints) >= STUCK_BIT_MIN_BOOTS else "SKIP",
              f"{len(stuck)} position(s)", f"0 constant bits (needs >= {STUCK_BIT_MIN_BOOTS} boots)"),
    ]
    return ColdBootVerdict(
        boot_cycles=len(ints), seed_bytes=nbytes, unique_seeds=unique, duplicate_seeds=len(ints) - unique,
        min_hamming_bits=min_hd, min_hamming_limit=hd_limit, pairs_compared=compared,
        aggregate_ones_ratio=round(ones / total_bits, 6), monobit_z=round(z, 4),
        stuck_bit_count=len(stuck), stuck_bit_positions=stuck[:64], passed=all(c.status in ("PASS", "SKIP") for c in checks),
        checks=[asdict(c) for c in checks])


# =============================================================================
# Demo fixtures: realistic RP2350B captures
# =============================================================================

def demo_trace_lines(kind: str, per_class: int = 2000, seed: int = 0xF1) -> List[str]:
    """Simulated RP2350B PIO/cycle-counter captures of a 4-digit PIN check on an external target.

    leaky   : early-exit compare, +312 cycles per matching digit; the fixed guess shares 2 leading digits.
    patched : constant-time compare (accumulate XOR over all digits), same work for every guess.
    Both include ~0.5% interrupt outliers (+2-4k cycles) and randomly interleaved classes.
    """
    rng = random.Random(seed)
    secret, fixed_guess = "1290", "1234"
    classes = ["fixed"] * per_class + ["random"] * per_class
    rng.shuffle(classes)
    lines = ["# f1 rp2350b capture: target=pin_check clk=150MHz trigger=GPIO2 response=GPIO3"]
    for seq, cls in enumerate(classes):
        guess = fixed_guess if cls == "fixed" else f"{rng.randrange(10000):04d}"
        base = 18_450.0 + rng.gauss(0.0, 38.0)
        if kind == "leaky":
            matched = 0
            for g, s in zip(guess, secret):
                if g != s:
                    break
                matched += 1
            base += 312 * matched
        else:
            base += 4 * 312   # every digit always processed
        if rng.random() < 0.005:
            base += rng.uniform(2000, 4000)
        lines.append(json.dumps({"seq": seq, "class": cls, "cycles": int(round(base))}))
    return lines


def demo_seed_lines(kind: str, boots: int = 64) -> List[str]:
    lines = []
    for boot in range(boots):
        if kind == "healthy":
            seed = hash_drbg(b"f1-coldboot-%d" % boot, 32)
        else:   # firmware seeds from a 12-bit free-running timer captured right after reset
            timer = (0x5A3 + 7 * (boot % 9)) & 0xFFF
            seed = bytes.fromhex("6a09e667f3bcc908bb67ae8584caa73b3c6ef372fe94f82ba54ff53a") + timer.to_bytes(4, "big")
        lines.append(json.dumps({"boot": boot, "reset_gpio": "GPIO6", "seed": seed.hex()}))
    return lines


DEMOS = {
    "leaky-pin-compare": ("traces", "leaky"),
    "patched-ct-compare": ("traces", "patched"),
    "cold-boot-healthy": ("seeds", "healthy"),
    "cold-boot-weak": ("seeds", "weak"),
}


def write_demo_fixtures(directory: str) -> int:
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    files = {
        "tvla_leaky_pin_compare.jsonl": demo_trace_lines("leaky"),
        "tvla_patched_ct_compare.jsonl": demo_trace_lines("patched"),
        "coldboot_seeds_healthy.jsonl": demo_seed_lines("healthy"),
        "coldboot_seeds_weak.jsonl": demo_seed_lines("weak"),
    }
    for name, lines in files.items():
        (root / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[OK] {TOOL} fixtures written to {root}/")
    for name, lines in files.items():
        print(f"     {name}  ({sum(1 for x in lines if not x.startswith('#'))} records)")
    return EXIT_PASS


# =============================================================================
# Orchestration
# =============================================================================

def open_lines(path: str) -> Iterator[str]:
    if path == "-":
        yield from io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
        return
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            yield from fh
    except FileNotFoundError:
        raise InputError(f"file not found: {path}") from None
    except IsADirectoryError:
        raise InputError(f"expected a file, got a directory: {path}") from None


def finish(record: Dict[str, Any], checks: List[Dict[str, str]], passed: bool, args: argparse.Namespace,
           title: str) -> int:
    verdict = "PASS" if passed else "FAIL"
    report = seal_report([record], verdict, {"failed_checks": [c["name"] for c in checks if c["status"] == "FAIL"]})
    if args.out:
        write_json_atomic(args.out, report)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_checks(title, [Check(**c) for c in checks], verdict, report["head_hash"], args.out))
    return EXIT_PASS if passed else EXIT_FAIL


def cmd_traces(lines: Iterable[str], args: argparse.Namespace, title: str) -> int:
    ts = parse_traces(lines, args.value_key, args.skip_invalid, args.clip_above)
    v = compute_tvla(ts, args.threshold, args.min_samples)
    outcome = "no_detectable_mean_difference" if v.constant_time_pass else "mean_difference_detected"
    checks = [*v.checks, asdict(Check("tvla.interpretation", "INFO", outcome, "supplied samples and threshold only"))]
    return finish({"kind": "tvla", **asdict(v), "outcome": outcome, "checks": checks},
                  checks, v.constant_time_pass, args, title)


def cmd_seeds(lines: Iterable[str], args: argparse.Namespace, title: str) -> int:
    v = evaluate_cold_boot_seeds(parse_seed_lines(lines), args.min_boots)
    return finish({"kind": "cold_boot_seeds", **asdict(v)}, v.checks, v.passed, args, title)


def run_self_test() -> int:
    def c_ct() -> str:
        v = compute_tvla(parse_traces(demo_trace_lines("patched", 600, seed=1)), min_per_class=100)
        expect(v.constant_time_pass, f"constant-time control flagged: |t|={v.welch_t_abs}")
        return f"|t|={v.welch_t_abs} <= 4.5"

    def c_leak() -> str:
        v = compute_tvla(parse_traces(demo_trace_lines("leaky", 600, seed=2)), min_per_class=100)
        expect(not v.constant_time_pass and v.leak_replicated, f"leak not caught/replicated: {v.welch_t_abs}")
        return f"|t|={v.welch_t_abs} > 4.5, replicated in both halves"

    def c_null() -> str:
        rng = random.Random(3)
        pool = [rng.gauss(1000.0, 25.0) for _ in range(2000)]
        v = compute_welch_tvla(pool[0::2], pool[1::2])
        expect(v.constant_time_pass, f"random-vs-random null control flagged: |t|={v.welch_t_abs}")
        return f"random-vs-random |t|={v.welch_t_abs}"

    def c_small_leak() -> str:
        rng = random.Random(4)
        f = [rng.gauss(1000.0, 10.0) + 3.0 for _ in range(5000)]
        r = [rng.gauss(1000.0, 10.0) for _ in range(5000)]
        v = compute_welch_tvla(f, r)
        expect(not v.constant_time_pass, f"0.3-sigma leak missed: |t|={v.welch_t_abs}")
        return f"3-cycle leak under 10-cycle jitter: |t|={v.welch_t_abs}"

    def c_stability() -> str:
        rng = random.Random(5)
        xs = [4_000_000_000.0 + rng.random() for _ in range(5000)]
        acc = WelfordAccumulator()
        for x in xs:
            acc.add(x)
        ref = statistics.variance(xs)
        rel = abs(acc.variance - ref) / ref
        expect(rel < 1e-6, f"Welford variance unstable at 4e9 offset: rel err {rel:.2e}")
        naive = (sum(x * x for x in xs) - sum(xs) ** 2 / len(xs)) / (len(xs) - 1)
        return f"rel err {rel:.1e} at 4e9 offset (naive formula: {naive:.3g})"

    def c_degenerate() -> str:
        same = compute_welch_tvla([840.0] * 50, [840.0] * 50)
        diff = compute_welch_tvla([840.0] * 50, [841.0] * 50)
        expect(same.constant_time_pass and same.welch_t_abs == 0.0, "identical constant classes must pass")
        expect(not diff.constant_time_pass and diff.t_saturated, "constant classes with different means must fail")
        return "zero variance: equal -> t=0, unequal -> saturated FAIL"

    def c_parsing() -> str:
        bad_inputs = [
            ['{"class":"fixed","cycles":10}', "not json"],
            ['{"class":"fixed","cycles":true}'],
            ['{"class":"fixed","cycles":NaN}'],
            ['{"class":"other","cycles":10}'],
            ['{"class":"fixed","cycles":10}', '{"class":"random","ns":10}'],
        ]
        for lines in bad_inputs:
            try:
                parse_traces(lines)
            except InputError:
                continue
            raise SelfTestError(f"malformed trace accepted: {lines}")
        try:
            compute_tvla(parse_traces([]))
        except InputError:
            pass
        else:
            raise SelfTestError("empty trace accepted")
        ts = parse_traces(["garbage from UART", '{"class":"F","cycles":5}'], skip_invalid=True)
        expect(ts.lines_skipped == 1 and ts.fixed.n == 1, "--skip-invalid accounting wrong")
        return "bad JSON/bool/NaN/class/units/empty refused"

    def c_seeds() -> str:
        good = evaluate_cold_boot_seeds(parse_seed_lines(demo_seed_lines("healthy")))
        weak = evaluate_cold_boot_seeds(parse_seed_lines(demo_seed_lines("weak")))
        expect(good.passed, f"healthy seeds rejected: {good.checks}")
        expect(not weak.passed and weak.duplicate_seeds > 0 and weak.stuck_bit_count > 0,
               "timer-derived seeds not rejected")
        for bad in (["zz11"], ["abc"], ['{"seed": ""}']):
            try:
                parse_seed_lines(bad)
            except InputError:
                continue
            raise SelfTestError(f"malformed seed accepted: {bad}")
        return f"healthy PASS; weak: {weak.duplicate_seeds} dups, {weak.stuck_bit_count} stuck bits"

    def c_chain() -> str:
        v = compute_tvla(parse_traces(demo_trace_lines("patched", 200, seed=6)), min_per_class=100)
        rep = seal_report([{"kind": "tvla", **asdict(v)}], "PASS", {"failed_checks": []})
        expect(not verify_report_dict(json.loads(json.dumps(rep))), "fresh report failed verification")
        bad = json.loads(json.dumps(rep))
        bad["chain"][1]["payload"]["welch_t_abs"] = 0.0
        expect(bool(verify_report_dict(bad)), "t-statistic tampering not detected")
        return "intact chain verified, edited t-value caught"

    return run_controls([
        ("constant-time control passes (|t| <= 4.5)", c_ct),
        ("early-exit compare leak detected", c_leak),
        ("random-vs-random null control passes", c_null),
        ("small leak under heavy jitter detected", c_small_leak),
        ("Welford numerical stability (large offsets)", c_stability),
        ("zero-variance / constant samples handled", c_degenerate),
        ("malformed / empty trace input refused", c_parsing),
        ("cold-boot seed audit (healthy vs timer-seeded)", c_seeds),
        ("SHA-256 report chain verify + tamper detection", c_chain),
    ])


EPILOG = """\
trace format (one JSON object per line, classes randomly interleaved):
  {"seq": 17, "class": "fixed", "cycles": 18874}
  {"seq": 18, "class": "random", "cycles": 18452}

examples:
  python3 scripts/f1_mcu_timing_tvla.py --self-test
  python3 scripts/f1_mcu_timing_tvla.py --demo leaky-pin-compare
  python3 scripts/f1_mcu_timing_tvla.py --write-demo-fixtures f1_fixtures
  python3 scripts/f1_mcu_timing_tvla.py --traces f1_fixtures/tvla_leaky_pin_compare.jsonl --out tvla.json

  # live from the MCU UART (non-JSON boot chatter ignored, interrupt outliers clipped)
  python3 scripts/f1_mcu_timing_tvla.py --traces - --skip-invalid --clip-above 25000 < /dev/ttyACM0

  python3 scripts/f1_mcu_timing_tvla.py --seeds f1_fixtures/coldboot_seeds_weak.jsonl

exit codes: 0 = pass, 1 = leakage / weak seeds detected, 2 = CLI or input error
"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="f1_mcu_timing_tvla.py",
        description="Flipper One RP2350B timing side-channel auditor (fixed-vs-random Welch t-test, "
                    "ISO/IEC 17825 |t| <= 4.5) and cold-boot seed auditor.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true", help="run built-in calibration controls and exit")
    mode.add_argument("--demo", choices=sorted(DEMOS), help="run a realistic simulated capture")
    mode.add_argument("--write-demo-fixtures", metavar="DIR", help="write sample trace / seed files to DIR")
    mode.add_argument("--verify-report", metavar="FILE", help="verify the SHA-256 hash chain of a report and exit")
    mode.add_argument("--traces", metavar="FILE", help="timing JSONL file, or '-' for stdin")
    mode.add_argument("--seeds", metavar="FILE", help="test-only cold-boot samples: hex or JSONL {\"seed\": hex}")
    ap.add_argument("--value-key", choices=VALUE_KEYS, help="timing field to use (default: auto-detect)")
    ap.add_argument("--threshold", type=float, default=ISO_17825_T_THRESHOLD, help="|t| threshold (default: 4.5)")
    ap.add_argument("--min-samples", type=int, default=DEFAULT_MIN_PER_CLASS,
                    help=f"minimum samples per class (default: {DEFAULT_MIN_PER_CLASS}, floor {HARD_MIN_PER_CLASS})")
    ap.add_argument("--clip-above", type=float, help="drop samples above this value (interrupt/preemption outliers)")
    ap.add_argument("--skip-invalid", action="store_true", help="skip non-JSON / malformed lines instead of failing")
    ap.add_argument("--min-boots", type=int, default=SEED_MIN_BOOTS,
                    help=f"minimum reset cycles for --seeds (default: {SEED_MIN_BOOTS})")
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
        if args.min_samples < HARD_MIN_PER_CLASS:
            raise InputError(f"--min-samples must be >= {HARD_MIN_PER_CLASS}")
        if not 0 < args.threshold < 1000 or not math.isfinite(args.threshold):
            raise InputError("--threshold must be a positive number")
        if args.min_boots < 2:
            raise InputError("--min-boots must be >= 2")
        if args.clip_above is not None and not (math.isfinite(args.clip_above) and args.clip_above > 0):
            raise InputError("--clip-above must be a positive finite number")
        if args.demo:
            kind, variant = DEMOS[args.demo]
            title = f"demo '{args.demo}'"
            if kind == "traces":
                return cmd_traces(demo_trace_lines(variant), args, title)
            return cmd_seeds(demo_seed_lines(variant), args, title)
        if args.traces:
            return cmd_traces(open_lines(args.traces), args, f"TVLA {'stdin' if args.traces == '-' else args.traces}")
        if args.seeds:
            return cmd_seeds(open_lines(args.seeds), args, f"cold-boot seeds {args.seeds}")
        ap.print_usage(sys.stderr)
        raise InputError("choose one of --traces, --seeds, --demo, --self-test, --write-demo-fixtures, --verify-report")
    except (InputError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Flipper One Field Validation Toolkit contributors
"""Compare quantized TFLite inference on CPU and Mesa Teflon/Rocket."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import math
import os
import platform
import re
import stat
import statistics
import sys
import time
from dataclasses import asdict, dataclass
from importlib.metadata import version
from pathlib import Path

from f1_npu_flow_triage import InputError, cmd_verify_report, seal_report, write_json_atomic

TOOL = "f1_npu_regression"
TOOL_VERSION = "2.1.0"
SCHEMA = "f1.npu.regression.v1"
INPUT_GENERATOR = "shake256-f1-quantized-v1"


@dataclass(frozen=True)
class TensorSpec:
    index: int
    name: str
    shape: tuple[int, ...]
    dtype: str
    scale: float
    zero_point: int

    @property
    def elements(self) -> int:
        return math.prod(self.shape)

    @classmethod
    def from_detail(cls, detail, np):
        shape = tuple(int(axis) for axis in detail["shape"])
        signature = tuple(int(axis) for axis in detail.get("shape_signature", shape))
        dtype = np.dtype(detail["dtype"]).name
        scale, zero_point = detail["quantization"]
        domain = {"int8": (-128, 127), "uint8": (0, 255)}
        if dtype not in domain or not math.isfinite(scale) or scale <= 0:
            raise InputError(f"{detail['name']}: expected a per-tensor quantized int8 or uint8 tensor")
        minimum, maximum = domain[dtype]
        if not minimum <= zero_point <= maximum:
            raise InputError(f"{detail['name']}: invalid zero point for {dtype}")
        if signature != shape or any(axis < 1 for axis in shape):
            raise InputError(f"{detail['name']}: expected a fixed, non-empty shape")
        return cls(int(detail["index"]), detail["name"], shape, dtype, float(scale), int(zero_point))


@dataclass
class TensorComparison:
    elements_compared: int = 0
    elements_outside_tolerance: int = 0
    max_error_lsb: int = 0

    def add(self, reference, candidate, tolerance: int) -> None:
        if len(reference) != len(candidate) or len(reference) == 0:
            raise InputError("output tensors have different or empty lengths")
        for cpu_value, delegate_value in zip(reference, candidate):
            error = abs(int(cpu_value) - int(delegate_value))
            self.elements_compared += 1
            self.elements_outside_tolerance += error > tolerance
            self.max_error_lsb = max(self.max_error_lsb, error)


def input_bytes(spec: TensorSpec, seed: int, case: int, position: int) -> bytes:
    """Generate identical input bytes without depending on a NumPy PRNG release."""
    key = f"{INPUT_GENERATOR}:{seed}:{case}:{position}:{spec.dtype}:{spec.shape}".encode("ascii")
    return hashlib.shake_256(key).digest(spec.elements)


def latency_summary(samples_ns: list[int]) -> dict:
    ordered = sorted(samples_ns)
    return {
        "samples": len(ordered),
        "min_ms": ordered[0] / 1e6,
        "median_ms": statistics.median(ordered) / 1e6,
        "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1] / 1e6,
    }


def comparison_result(comparisons: list[TensorComparison], tolerance: int) -> dict:
    passed = all(result.elements_outside_tolerance == 0 for result in comparisons)
    return {
        "status": "match" if passed else "mismatch",
        "tolerance_lsb": tolerance,
        "outputs": [asdict(result) for result in comparisons],
    }


def load_runtime():
    try:
        np = importlib.import_module("numpy")
    except ImportError as exc:
        raise InputError(f"NumPy is required for model runs: {exc}") from exc

    for package in ("ai_edge_litert", "tflite_runtime"):
        module = f"{package}.interpreter"
        try:
            runtime = importlib.import_module(module)
        except ModuleNotFoundError as exc:
            if exc.name not in (package, module):
                raise InputError(f"cannot import {module}: {exc}") from exc
        else:
            return np, runtime, {"package": package, "version": version(package), "numpy": np.__version__}
    raise InputError("install ai-edge-litert or tflite-runtime for model runs")


class InterpreterRun:
    def __init__(self, runtime, np, model: bytes, threads: int, delegate: Path | None = None):
        resolver = runtime.OpResolverType.BUILTIN_WITHOUT_DEFAULT_DELEGATES
        delegates = [runtime.load_delegate(str(delegate))] if delegate else []
        self.interpreter = runtime.Interpreter(
            model_content=model, num_threads=threads, experimental_op_resolver_type=resolver,
            experimental_delegates=delegates,
        )
        self.interpreter.allocate_tensors()
        self.inputs = [TensorSpec.from_detail(entry, np) for entry in self.interpreter.get_input_details()]
        self.outputs = [TensorSpec.from_detail(entry, np) for entry in self.interpreter.get_output_details()]
        if not self.inputs or not self.outputs:
            raise InputError("model must expose at least one input and output")

    def delegate_partitions(self) -> int:
        get_ops = getattr(self.interpreter, "_get_ops_details", None)
        if get_ops is None:
            raise InputError("this runtime cannot report delegated partitions")
        return sum(entry["op_name"] == "DELEGATE" for entry in get_ops())

    def invoke(self, inputs, read_outputs: bool = True):
        for spec, values in zip(self.inputs, inputs):
            self.interpreter.set_tensor(spec.index, values)
        before = time.perf_counter_ns()
        self.interpreter.invoke()
        elapsed = time.perf_counter_ns() - before
        outputs = [self.interpreter.get_tensor(spec.index) for spec in self.outputs] if read_outputs else []
        return elapsed, outputs


def rocket_devices() -> list[str]:
    """Report Rocket character devices open in this process, using sysfs driver links."""
    devices = set()
    for fd in Path("/proc/self/fd").iterdir():
        try:
            info = fd.stat()
            if stat.S_ISCHR(info.st_mode):
                identity = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
                driver = Path(f"/sys/dev/char/{identity}/device/driver").resolve(strict=True)
                if driver.name == "rocket":
                    devices.add(identity)
        except OSError:
            continue
    return sorted(devices)


def board_model() -> str | None:
    try:
        return Path("/proc/device-tree/model").read_bytes().rstrip(b"\0").decode("utf-8", errors="replace")
    except OSError:
        return None


def make_fixtures(np, specs: list[TensorSpec], seed: int, cases: int):
    fixtures, fingerprints = [], []
    for case in range(cases):
        buffers = [input_bytes(spec, seed, case, position) for position, spec in enumerate(specs)]
        fixtures.append([np.frombuffer(raw, dtype=spec.dtype).reshape(spec.shape)
                         for raw, spec in zip(buffers, specs)])
        fingerprints.append([hashlib.sha256(raw).hexdigest() for raw in buffers])
    return fixtures, fingerprints


def warmup(cpu, delegated, inputs, rounds: int) -> None:
    for _ in range(rounds):
        cpu.invoke(inputs, read_outputs=False)
        if delegated:
            delegated.invoke(inputs, read_outputs=False)


def delegate_evidence(delegated: InterpreterRun, before: list[str], library: Path,
                      digest: str, mesa_revision: str) -> dict:
    partitions = delegated.delegate_partitions()
    new_devices = sorted(set(rocket_devices()) - set(before))
    if partitions < 1 or not new_devices:
        raise InputError(
            f"delegate use could not be established ({partitions} delegated partitions, "
            f"{len(new_devices)} newly opened Rocket devices); comparison inconclusive"
        )
    return {
        "library": library.name,
        "library_sha256": digest,
        "mesa_revision": mesa_revision,
        "delegate_partitions": partitions,
        "rocket_devices": new_devices,
        "full_graph_coverage": "unknown",
    }


def measure(cpu, delegated, fixtures, args) -> dict:
    cpu_samples, delegate_samples = [], []
    comparisons = [TensorComparison() for _ in cpu.outputs]
    for repeat in range(args.runs):
        for case, inputs in enumerate(fixtures):
            if delegated and (repeat * len(fixtures) + case) % 2:
                delegate_ns, actual = delegated.invoke(inputs)
                cpu_ns, reference = cpu.invoke(inputs)
            else:
                cpu_ns, reference = cpu.invoke(inputs)
                if delegated:
                    delegate_ns, actual = delegated.invoke(inputs)
            cpu_samples.append(cpu_ns)
            if delegated:
                delegate_samples.append(delegate_ns)
                for spec, metrics, expected, observed in zip(cpu.outputs, comparisons, reference, actual):
                    if expected.shape != spec.shape or observed.shape != spec.shape:
                        raise InputError(f"{spec.name}: unexpected output shape")
                    if expected.dtype.name != spec.dtype or observed.dtype.name != spec.dtype:
                        raise InputError(f"{spec.name}: unexpected output dtype")
                    metrics.add(expected.ravel(), observed.ravel(), args.tolerance_lsb)

    timing = {"cpu": latency_summary(cpu_samples)}
    correctness = {"status": "not_run"}
    if delegated:
        timing["teflon_rocket"] = latency_summary(delegate_samples)
        correctness = comparison_result(comparisons, args.tolerance_lsb)
    return {"timing": timing, "correctness": correctness}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_model(args) -> dict:
    model = args.model.read_bytes()
    model_hash = hashlib.sha256(model).hexdigest()
    if args.expect_model_sha256 and model_hash != args.expect_model_sha256.lower():
        raise InputError(f"model SHA-256 mismatch; got {model_hash}")
    np, runtime, runtime_metadata = load_runtime()
    cpu = InterpreterRun(runtime, np, model, args.threads)
    delegated, evidence = None, None
    if args.delegate:
        library = args.delegate.resolve(strict=True)
        if not library.is_file():
            raise InputError("delegate path must be a shared library file")
        before = rocket_devices()
        delegate_hash = sha256_file(library)
        delegated = InterpreterRun(runtime, np, model, args.threads, library)
        if (cpu.inputs, cpu.outputs) != (delegated.inputs, delegated.outputs):
            raise InputError("CPU and delegated interpreters expose different tensor metadata")

    fixtures, fingerprints = make_fixtures(np, cpu.inputs, args.seed, args.cases)
    warmup(cpu, delegated, fixtures[0], args.warmup)
    if delegated:
        evidence = delegate_evidence(delegated, before, library, delegate_hash, args.mesa_revision)
    measurements = measure(cpu, delegated, fixtures, args)
    if delegated:
        final = delegate_evidence(delegated, before, library, delegate_hash, args.mesa_revision)
        if final != evidence:
            raise InputError("delegate evidence changed during measurement")
    return {
        "kind": "inference_regression",
        "evidence_scope": "teflon_rocket_comparison" if delegated else "cpu_baseline",
        "model": {"filename": args.model.name, "sha256": model_hash,
                  "inputs": [asdict(spec) for spec in cpu.inputs], "outputs": [asdict(spec) for spec in cpu.outputs]},
        "fixtures": {"generator": INPUT_GENERATOR, "seed": args.seed, "input_sha256_by_case": fingerprints},
        "environment": {"board": board_model(), "kernel": platform.release(), "runtime": runtime_metadata},
        "parameters": {"warmup_per_backend": args.warmup, "runs_per_case": args.runs,
                       "cases": args.cases, "threads": args.threads},
        "delegate_evidence": evidence,
        **measurements,
    }


def demo_record(kind: str, tolerance: int) -> dict:
    metrics = TensorComparison()
    metrics.add([0, 127, 255], [0, 128, 251 if kind == "mismatch" else 255], tolerance)
    return {
        "kind": "inference_regression",
        "evidence_scope": "synthetic_demo",
        "timing": None,
        "delegate_evidence": None,
        "correctness": comparison_result([metrics], tolerance),
    }


def emit(record: dict, args) -> int:
    status = record["correctness"]["status"]
    verdict = "FAIL" if status == "mismatch" else "PASS"
    report = seal_report([record], verdict, {
        "evidence_scope": record["evidence_scope"], "comparison_status": status,
    }, schema=SCHEMA, tool=TOOL, version=TOOL_VERSION)
    if args.out:
        write_json_atomic(args.out, report)
    if args.json:
        print(json.dumps(report, indent=2, allow_nan=False))
    else:
        print(f"{record['evidence_scope']}: {verdict} (comparison: {status})")
        for name, result in (record["timing"] or {}).items():
            print(f"  {name}: median {result['median_ms']:.3f} ms; p95 {result['p95_ms']:.3f} ms"
                  f" ({result['samples']} invocations)")
        print(f"  SHA-256 chain head: {report['head_hash']}")
    return int(verdict == "FAIL")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--model", type=Path, help="fixed-shape quantized .tflite model")
    mode.add_argument("--demo", choices=("match", "mismatch"), help="synthetic comparison without hardware")
    mode.add_argument("--verify-report", type=Path, help="verify a saved SHA-256 report")
    backend = parser.add_mutually_exclusive_group()
    backend.add_argument("--cpu-only", action="store_true", help="measure a CPU baseline")
    backend.add_argument("--delegate", type=Path, help="path to the local Mesa libteflon.so")
    parser.add_argument("--mesa-revision", help="Mesa version or commit used to build the delegate")
    parser.add_argument("--expect-model-sha256", help="required hash of the supplied model")
    parser.add_argument("--seed", type=int, default=20261207)
    parser.add_argument("--cases", type=int, choices=range(1, 17), metavar="1..16", default=3)
    parser.add_argument("--runs", type=int, choices=range(1, 101), metavar="1..100", default=10)
    parser.add_argument("--warmup", type=int, choices=range(1, 51), metavar="1..50", default=3)
    parser.add_argument("--threads", type=int, choices=range(1, 17), metavar="1..16", default=1)
    parser.add_argument("--tolerance-lsb", type=int, default=1, help="maximum absolute error per output element")
    parser.add_argument("--out", type=Path, help="write the sealed JSON report atomically")
    parser.add_argument("--json", action="store_true", help="print the sealed JSON report")
    args = parser.parse_args(argv)
    try:
        if args.expect_model_sha256 and not re.fullmatch(r"[a-fA-F0-9]{64}", args.expect_model_sha256):
            raise InputError("--expect-model-sha256 must have 64 hexadecimal digits")
        if not 0 <= args.tolerance_lsb <= 255:
            raise InputError("--tolerance-lsb must be between 0 and 255")
        if args.model and not (args.cpu_only or args.delegate):
            raise InputError("--model requires --cpu-only or --delegate")
        if (args.cpu_only or args.delegate) and not args.model:
            raise InputError("backend selection requires --model")
        if args.delegate and (sys.platform != "linux" or not args.mesa_revision or not args.mesa_revision.strip()):
            raise InputError("--delegate requires Linux and --mesa-revision")
        if args.out and any(args.out.resolve() == source.resolve()
                            for source in (args.model, args.delegate, args.verify_report) if source):
            raise InputError("--out must be different from the model, delegate and input report")
        if args.verify_report:
            return cmd_verify_report(str(args.verify_report))
        record = demo_record(args.demo, args.tolerance_lsb) if args.demo else run_model(args)
        return emit(record, args)
    except (InputError, OSError, ImportError, RuntimeError, ValueError, AttributeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

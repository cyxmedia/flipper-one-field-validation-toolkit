#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Flipper One Field Validation Toolkit contributors
"""
f1_subsys_validate.py
=====================
Zero-dependency subsystem validation harness for Flipper One (RK3576, Linux).

Two checks, one sealed report:

  net  Read-only /proc/net inspection before plugging into an untrusted LAN:
       IPv4/IPv6 default routes, global IPv6 addresses (incl. MAC-derived
       EUI-64), resolver hygiene, and LAN-chatty / exposed listeners.
  rng  Hardware TRNG health on a raw sample (/dev/hwrng or a captured dump):
       NIST SP 800-90B most-common-value min-entropy, Repetition Count Test,
       Adaptive Proportion Test, Shannon entropy, monobit balance, and
       longest bit-run.

Every run is sealed into a SHA-256 hash-chained JSON report that can be
re-verified offline (--verify-report) and optionally logged to SQLite for
hardware-in-the-loop regression tracking.

The tool reads host state without changing it. Reports and logs are optional.

Exit codes: 0 = pass, 1 = validation failure, 2 = CLI or input error.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import platform
import select
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, TypeVar

TOOL = "f1_subsys_validate"
TOOL_VERSION = "2.0.1"
SCHEMA = "f1.subsys.validate.v2"

EXIT_PASS, EXIT_FAIL, EXIT_USAGE = 0, 1, 2
GENESIS_HASH = "0" * 64
Record = TypeVar("Record")

# --- RNG acceptance thresholds ------------------------------------------------
H_CLAIM_BITS = 6.5            # claimed min-entropy per byte used by RCT/APT and MCV gate
SHANNON_MIN_BITS = 7.80       # plug-in Shannon estimate, bits per byte
MONOBIT_Z_MAX = 4.5           # |z| of ones count vs. n/2 (approx. alpha 7e-6)
HEALTH_ALPHA_EXP = 20         # SP 800-90B 4.4 false-positive rate alpha = 2^-20
APT_WINDOW = 512              # SP 800-90B 4.4.2 window for non-binary sources
LONGEST_RUN_MARGIN = 14       # longest run must be <= ceil(log2(n_bits)) + margin
MIN_SAMPLE_BYTES = 8192       # below this the MCV upper bound is too loose for 6.5 b/B
DEFAULT_SAMPLE_BYTES = 16384
MAX_SAMPLE_BYTES = 1024 * 1024

# --- Network hygiene ----------------------------------------------------------
NET_FILES = ("route", "ipv6_route", "if_inet6", "tcp", "tcp6", "udp", "udp6")
CHATTY_UDP_PORTS = {
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    1900: "SSDP/UPnP",
    3702: "WS-Discovery",
    5353: "mDNS",
    5355: "LLMNR",
}
RTF_UP = 0x0001
RTF_REJECT = 0x0200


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
# RNG health (NIST SP 800-90B inspired)
# =============================================================================

@dataclass
class RngHealthResult:
    source: str
    sample_bytes: int
    min_entropy_mcv_bits: float
    shannon_entropy_bits: float
    ones_ratio: float
    monobit_z: float
    longest_run_bits: int
    longest_run_limit: int
    rct_cutoff: int
    rct_longest_repeat: int
    apt_cutoff: int
    apt_windows: int
    apt_max_count: int
    checks: List[Dict[str, str]] = field(default_factory=list)
    passed: bool = False


def rct_cutoff(h_bits: float) -> int:
    """SP 800-90B 4.4.1: C = 1 + ceil(-log2(alpha) / H)."""
    return 1 + math.ceil(HEALTH_ALPHA_EXP / h_bits)


def apt_cutoff(h_bits: float, window: int = APT_WINDOW) -> int:
    """SP 800-90B 4.4.2: C = 1 + CRITBINOM(W, 2^-H, 1 - alpha), computed in log space."""
    p = 2.0 ** -h_bits
    alpha = 2.0 ** -HEALTH_ALPHA_EXP
    log_p, log_q = math.log(p), math.log1p(-p)
    lg_n = math.lgamma(window + 1)
    cdf = 0.0
    for k in range(window + 1):
        cdf += math.exp(lg_n - math.lgamma(k + 1) - math.lgamma(window - k + 1) + k * log_p + (window - k) * log_q)
        if 1.0 - cdf <= alpha:
            return k + 1
    return window


def evaluate_rng_bytes(data: bytes, source_label: str = "memory") -> RngHealthResult:
    n = len(data)
    if n < MIN_SAMPLE_BYTES:
        raise InputError(f"RNG sample has {n} bytes; at least {MIN_SAMPLE_BYTES} are required "
                         f"for a meaningful {H_CLAIM_BITS} bits/byte min-entropy bound")
    counts = [data.count(i) for i in range(256)]

    # Most-common-value estimate with 99% upper confidence bound (SP 800-90B 6.3.1).
    p_hat = max(counts) / n
    p_u = min(1.0, p_hat + 2.576 * math.sqrt(p_hat * (1.0 - p_hat) / (n - 1)))
    h_mcv = -math.log2(p_u)

    shannon = -sum((c / n) * math.log2(c / n) for c in counts if c)

    n_bits = n * 8
    as_int = int.from_bytes(data, "big")
    ones = bin(as_int).count("1")
    monobit_z = (ones - n_bits / 2.0) / math.sqrt(n_bits / 4.0)
    bits = format(as_int, f"0{n_bits}b")
    longest = max(max(map(len, bits.split("0"))), max(map(len, bits.split("1"))))
    run_limit = math.ceil(math.log2(n_bits)) + LONGEST_RUN_MARGIN

    # Repetition Count Test: longest run of identical consecutive bytes.
    rct_c = rct_cutoff(H_CLAIM_BITS)
    rep = best_rep = 1
    for i in range(1, n):
        if data[i] == data[i - 1]:
            rep += 1
            if rep > best_rep:
                best_rep = rep
        else:
            rep = 1

    # Adaptive Proportion Test over non-overlapping windows.
    apt_c = apt_cutoff(H_CLAIM_BITS)
    windows = n // APT_WINDOW
    apt_max = 0
    for w in range(windows):
        block = data[w * APT_WINDOW:(w + 1) * APT_WINDOW]
        apt_max = max(apt_max, block.count(block[0]))

    checks = [
        Check("rng.min_entropy_mcv", "PASS" if h_mcv >= H_CLAIM_BITS else "FAIL",
              f"{h_mcv:.4f} bits/byte", f">= {H_CLAIM_BITS:.2f} (SP 800-90B 6.3.1)"),
        Check("rng.repetition_count", "PASS" if best_rep < rct_c else "FAIL",
              f"max repeat {best_rep}", f"< {rct_c} (SP 800-90B 4.4.1)"),
        Check("rng.adaptive_proportion", "PASS" if apt_max < apt_c else "FAIL",
              f"max {apt_max}/{APT_WINDOW}", f"< {apt_c} (SP 800-90B 4.4.2)"),
        Check("rng.shannon_entropy", "PASS" if shannon >= SHANNON_MIN_BITS else "FAIL",
              f"{shannon:.4f} bits/byte", f">= {SHANNON_MIN_BITS:.2f}"),
        Check("rng.monobit_balance", "PASS" if abs(monobit_z) <= MONOBIT_Z_MAX else "FAIL",
              f"ones={ones / n_bits:.5f} z={monobit_z:+.2f}", f"|z| <= {MONOBIT_Z_MAX}"),
        Check("rng.longest_bit_run", "PASS" if longest <= run_limit else "FAIL",
              f"{longest} bits", f"<= {run_limit}"),
    ]
    return RngHealthResult(
        source=source_label,
        sample_bytes=n,
        min_entropy_mcv_bits=round(h_mcv, 4),
        shannon_entropy_bits=round(shannon, 4),
        ones_ratio=round(ones / n_bits, 6),
        monobit_z=round(monobit_z, 4),
        longest_run_bits=longest,
        longest_run_limit=run_limit,
        rct_cutoff=rct_c,
        rct_longest_repeat=best_rep,
        apt_cutoff=apt_c,
        apt_windows=windows,
        apt_max_count=apt_max,
        checks=[asdict(c) for c in checks],
        passed=all(c.status == "PASS" for c in checks),
    )


def read_rng_source(path: str, n: int, timeout_s: float) -> bytes:
    """Read exactly n bytes, looping over short reads (common on /dev/hwrng)."""
    if not Path(path).exists():
        raise InputError(f"RNG source not found: {path} (on a host without a hardware TRNG, "
                         f"use --rng-source /dev/urandom for a dry run)")
    buf = bytearray()
    deadline = time.monotonic() + timeout_s
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except OSError as exc:
        raise InputError(f"cannot open RNG source {path}: {exc.strerror}") from None
    try:
        while len(buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise InputError(f"short read from {path}: {len(buf)} of {n} bytes after {timeout_s:g} s")
            try:
                chunk = os.read(fd, min(65536, n - len(buf)))
            except BlockingIOError:
                select.select([fd], [], [], remaining)
                continue
            if not chunk:
                raise InputError(f"short read from {path}: EOF after {len(buf)} of {n} bytes")
            buf += chunk
    finally:
        os.close(fd)
    return bytes(buf)


# =============================================================================
# Network isolation (/proc/net)
# =============================================================================

@dataclass
class NetIsolationResult:
    sources_missing: List[str]
    default_routes_v4: List[Dict[str, str]]
    default_routes_v6: List[Dict[str, str]]
    global_ipv6_addrs: List[Dict[str, Any]]
    nameservers: List[str]
    non_loopback_nameservers: List[str]
    chatty_udp_listeners: List[Dict[str, Any]]
    exposed_tcp_listeners: List[Dict[str, Any]]
    expect_isolated: bool
    checks: List[Dict[str, str]] = field(default_factory=list)
    passed: bool = False


def _le_ipv4(hex8: str) -> str:
    return str(ipaddress.IPv4Address(bytes.fromhex(hex8)[::-1]))


def _proc_ipv6(hex32: str, word_le: bool) -> ipaddress.IPv6Address:
    raw = bytes.fromhex(hex32)
    if word_le:  # /proc/net/tcp6 stores four little-endian 32-bit words
        raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
    return ipaddress.IPv6Address(raw)


def proc_rows(lines: Sequence[str], source: str, width: int,
              header: Sequence[str] = ()) -> Iterator[Tuple[int, List[str]]]:
    """Yield numbered rows, rejecting truncated files and malformed record widths."""
    for lineno, line in enumerate(lines, 1):
        parts = line.split()
        if lineno == 1 and header:
            if parts[:len(header)] != list(header):
                raise InputError(f"{source} line 1: missing expected header")
            continue
        if not parts:
            continue
        if len(parts) < width:
            raise InputError(f"{source} line {lineno}: incomplete record")
        yield lineno, parts
    if header and not lines:
        raise InputError(f"{source} line 1: missing expected header")


def parse_ipv4_default_routes(lines: Sequence[str]) -> List[Dict[str, str]]:
    found = []
    for lineno, parts in proc_rows(lines, "route", 8, ("Iface", "Destination", "Gateway", "Flags")):
        try:
            destination = _le_ipv4(parts[1])
            gateway = _le_ipv4(parts[2])
            flags = int(parts[3], 16)
            mask = _le_ipv4(parts[7])
        except ValueError:
            raise InputError(f"route line {lineno}: invalid address, mask or flags") from None
        if destination == mask == "0.0.0.0" and flags & RTF_UP:
            found.append({"iface": parts[0], "gateway": gateway})
    return found


def parse_ipv6_default_routes(lines: Sequence[str]) -> List[Dict[str, str]]:
    found = []
    for lineno, parts in proc_rows(lines, "ipv6_route", 10):
        try:
            destination = _proc_ipv6(parts[0], word_le=False)
            prefix = int(parts[1], 16)
            gateway = _proc_ipv6(parts[4], word_le=False)
            flags = int(parts[8], 16)
            if not 0 <= prefix <= 128:
                raise ValueError
        except ValueError:
            raise InputError(f"ipv6_route line {lineno}: invalid address, prefix or flags") from None
        if destination.is_unspecified and prefix == 0 and not flags & RTF_REJECT and parts[9] != "lo":
            found.append({"iface": parts[9], "gateway": str(gateway)})
    return found


def parse_global_ipv6(lines: Sequence[str]) -> List[Dict[str, Any]]:
    found = []
    for lineno, parts in proc_rows(lines, "if_inet6", 6):
        try:
            addr = _proc_ipv6(parts[0], word_le=False)
            scope = int(parts[3], 16)
        except ValueError:
            raise InputError(f"if_inet6 line {lineno}: invalid address or scope") from None
        if scope == 0x00 and not addr.is_loopback:
            found.append({
                "iface": parts[5],
                "address": str(addr),
                "ula": addr in ipaddress.IPv6Network("fc00::/7"),
                "eui64_mac_derived": addr.packed[11:13] == b"\xff\xfe",
            })
    return found


def parse_listeners(lines: Sequence[str], proto: str, v6: bool) -> List[Dict[str, Any]]:
    wanted_state = "0A" if proto == "tcp" else "07"   # TCP LISTEN / UDP unconnected
    found = []
    source = proto + ("6" if v6 else "")
    for lineno, parts in proc_rows(lines, source, 4, ("sl", "local_address")):
        try:
            host_hex, port_hex = parts[1].split(":")
            addr = _proc_ipv6(host_hex, word_le=True) if v6 else ipaddress.IPv4Address(bytes.fromhex(host_hex)[::-1])
            port = int(port_hex, 16)
            state = int(parts[3], 16)
            if not 0 <= port <= 65535 or not 0 <= state <= 255:
                raise ValueError
        except ValueError:
            raise InputError(f"{source} line {lineno}: invalid local address, port or state") from None
        if parts[3].upper() != wanted_state or addr.is_loopback:
            continue
        found.append({"proto": source, "address": str(addr), "port": port})
    return found


def parse_nameservers(lines: Sequence[str]) -> List[str]:
    ns = []
    for lineno, line in enumerate(lines, 1):
        tokens = line.split("#", 1)[0].split()
        if not tokens or tokens[0] != "nameserver":
            continue
        try:
            ip = tokens[1]
            ipaddress.ip_address(ip)
        except (IndexError, ValueError):
            raise InputError(f"resolv.conf line {lineno}: invalid nameserver address") from None
        ns.append(ip)
    return ns


def _is_loopback_ns(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _read_lines(path: Path) -> Optional[List[str]]:
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except (FileNotFoundError, NotADirectoryError, PermissionError):
        return None
    except UnicodeDecodeError:
        raise InputError(f"{path}: invalid UTF-8") from None


def load_net_sources(snapshot: Optional[str]) -> Dict[str, Optional[List[str]]]:
    base = Path(snapshot) if snapshot else None
    if base is not None and not base.is_dir():
        raise InputError(f"--net-snapshot is not a directory: {snapshot}")
    sources: Dict[str, Optional[List[str]]] = {}
    for name in NET_FILES:
        sources[name] = _read_lines(base / name if base else Path("/proc/net") / name)
    sources["resolv.conf"] = _read_lines(base / "resolv.conf" if base else Path("/etc/resolv.conf"))
    return sources


def inspect_net(sources: Dict[str, Optional[List[str]]], expect_isolated: bool) -> NetIsolationResult:
    missing = sorted(k for k in (*NET_FILES, "resolv.conf") if sources.get(k) is None)

    def parse(key: str, parser: Callable[..., List[Record]], *args: Any) -> List[Record]:
        lines = sources.get(key)
        return [] if lines is None else parser(lines, *args)

    v4 = parse("route", parse_ipv4_default_routes)
    v6 = parse("ipv6_route", parse_ipv6_default_routes)
    g6 = parse("if_inet6", parse_global_ipv6)
    ns = parse("resolv.conf", parse_nameservers)
    bad_ns = [ip for ip in ns if not _is_loopback_ns(ip)]
    udp = parse("udp", parse_listeners, "udp", False) + parse("udp6", parse_listeners, "udp", True)
    chatty = [dict(u, service=CHATTY_UDP_PORTS[u["port"]]) for u in udp if u["port"] in CHATTY_UDP_PORTS]
    tcp = parse("tcp", parse_listeners, "tcp", False) + parse("tcp6", parse_listeners, "tcp", True)

    gate = "FAIL" if expect_isolated else "INFO"

    def status(source: str, bad: bool) -> str:
        if sources.get(source) is None:
            return "SKIP"
        return gate if bad else "PASS"

    checks: List[Check] = []
    if missing:
        checks.append(Check("net.sources", "FAIL" if expect_isolated else "SKIP",
                            f"missing: {','.join(missing)}",
                            "complete snapshot required" if expect_isolated else "partial inventory"))
    eui = sum(1 for a in g6 if a["eui64_mac_derived"])
    via = f" (via {v4[0]['gateway']} on {v4[0]['iface']})" if v4 else ""
    checks += [
        Check("net.default_route_v4", status("route", bool(v4)), f"{len(v4)} route(s)", "== 0 when isolated" + via),
        Check("net.default_route_v6", status("ipv6_route", bool(v6)), f"{len(v6)} route(s)", "== 0 when isolated"),
        Check("net.global_ipv6_addrs", status("if_inet6", bool(g6)), f"{len(g6)} addr ({eui} EUI-64)",
              "== 0 when isolated (SLAAC EUI-64 leaks the MAC)" if eui else "== 0 when isolated"),
        Check("net.dns_loopback_only", status("resolv.conf", bool(bad_ns)),
              f"{len(ns) - len(bad_ns)}/{len(ns)} loopback", "all nameservers on 127.0.0.0/8 or ::1"),
        Check("net.chatty_udp_listeners", gate if chatty else (
            "SKIP" if {"udp", "udp6"}.intersection(missing) else "PASS"),
              ",".join(f"{c['service']}:{c['port']}" for c in chatty) or "none",
              "no mDNS/LLMNR/NetBIOS/SSDP/WSD responders"),
        Check("net.exposed_tcp_listeners", "WARN" if tcp else (
            "SKIP" if {"tcp", "tcp6"}.intersection(missing) else "PASS"),
              ",".join(sorted({str(t["port"]) for t in tcp}, key=int)) or "none",
              "review: services reachable from the LAN"),
    ]
    return NetIsolationResult(
        sources_missing=missing,
        default_routes_v4=v4,
        default_routes_v6=v6,
        global_ipv6_addrs=g6,
        nameservers=ns,
        non_loopback_nameservers=bad_ns,
        chatty_udp_listeners=chatty,
        exposed_tcp_listeners=tcp,
        expect_isolated=expect_isolated,
        checks=[asdict(c) for c in checks],
        passed=not any(c.status == "FAIL" for c in checks),
    )


# =============================================================================
# SQLite HIL regression log
# =============================================================================

def persist_sqlite(db_path: str, report: Dict[str, Any], label: str) -> Dict[str, Any]:
    import sqlite3  # stdlib; imported lazily so the rest of the tool works if the module is stripped

    path = Path(db_path)
    if path.parent and not path.parent.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
    try:
        conn = sqlite3.connect(str(path))
    except sqlite3.Error as exc:
        raise InputError(f"cannot open SQLite database {db_path}: {exc}") from None
    try:
        with conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS runs ("
                " id INTEGER PRIMARY KEY AUTOINCREMENT, generated_utc TEXT NOT NULL,"
                " tool TEXT NOT NULL, label TEXT NOT NULL, verdict TEXT NOT NULL,"
                " head_hash TEXT NOT NULL, report_json TEXT NOT NULL)"
            )
            cur = conn.execute(
                "INSERT INTO runs (generated_utc, tool, label, verdict, head_hash, report_json) VALUES (?,?,?,?,?,?)",
                (report["chain"][0]["payload"]["generated_utc"], TOOL, label, report["verdict"],
                 report["head_hash"], json.dumps(report, separators=(",", ":"))),
            )
            run_id = cur.lastrowid
        recent = [r[0] for r in conn.execute(
            "SELECT verdict FROM runs WHERE label = ? ORDER BY id DESC LIMIT 10", (label,))]
    except sqlite3.Error as exc:
        raise InputError(f"SQLite error on {db_path}: {exc}") from None
    finally:
        conn.close()
    return {"run_id": run_id, "label": label, "recent_runs": len(recent),
            "recent_pass": recent.count("PASS"), "recent_fail": recent.count("FAIL")}


# =============================================================================
# Demo fixtures (realistic synthetic Flipper One states)
# =============================================================================

_ROUTE_HDR = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
_LO_V6_REJECT = ("00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
                 "00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo")
_SOCK_HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
_SOCK_TAIL = "00000000:00000000 00:00000000 00000000     0        0 18211"


def demo_net_snapshot(kind: str) -> Dict[str, List[str]]:
    """Return /proc/net-style file contents for an 'isolated' or 'untrusted_lan' host."""
    if kind == "isolated":
        return {
            "route": [_ROUTE_HDR],
            "ipv6_route": [_LO_V6_REJECT],
            "if_inet6": ["00000000000000000000000000000001 01 80 10 80       lo"],
            "tcp": [_SOCK_HDR, f"   0: 0100007F:0016 00000000:0000 0A {_SOCK_TAIL}"],
            "tcp6": [_SOCK_HDR],
            "udp": [_SOCK_HDR, f"   0: 3500007F:0035 00000000:0000 07 {_SOCK_TAIL}"],
            "udp6": [_SOCK_HDR],
            "resolv.conf": ["# stub resolver only", "nameserver 127.0.0.1", "options edns0"],
        }
    # DHCP + SLAAC came up automatically on eth0 the moment the cable was plugged in.
    return {
        "route": [_ROUTE_HDR,
                  "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0",
                  "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0"],
        "ipv6_route": [
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
            "fe800000000000000000000000000001 00000400 00000001 00000000 00450003     eth0",
            _LO_V6_REJECT],
        "if_inet6": ["20010db800120034021122fffe334455 02 40 00 00     eth0",
                     "fe80000000000000021122fffe334455 02 40 20 80     eth0",
                     "00000000000000000000000000000001 01 80 10 80       lo"],
        "tcp": [_SOCK_HDR, f"   0: 00000000:0016 00000000:0000 0A {_SOCK_TAIL}"],
        "tcp6": [_SOCK_HDR, "   0: 00000000000000000000000000000000:0016 "
                            f"00000000000000000000000000000000:0000 0A {_SOCK_TAIL}"],
        "udp": [_SOCK_HDR,
                f"   0: 00000000:14E9 00000000:0000 07 {_SOCK_TAIL}",
                f"   1: 00000000:14EB 00000000:0000 07 {_SOCK_TAIL}"],
        "udp6": [_SOCK_HDR],
        "resolv.conf": ["# Generated by dhclient", "search corp.example", "nameserver 192.168.1.1",
                        "nameserver 8.8.8.8"],
    }


def demo_rng(kind: str, n: int = DEFAULT_SAMPLE_BYTES) -> bytes:
    good = hash_drbg(b"f1-demo-trng-healthy", n)
    if kind == "healthy":
        return good
    if kind == "stuck_bit":   # ring-oscillator lock-in: bit 4 stuck at 0
        return bytes(b & 0xEF for b in good)
    if kind == "low_nibble":  # only 16 distinct symbols
        return bytes(b & 0x0F for b in good)
    raise ValueError(kind)


DEMO_SCENARIOS = {
    "isolated-ok": ("isolated", "healthy"),
    "untrusted-lan-leak": ("untrusted_lan", "healthy"),
    "stuck-trng": ("isolated", "stuck_bit"),
}


def write_demo_fixtures(directory: str) -> int:
    root = Path(directory)
    written = []
    for kind in ("isolated", "untrusted_lan"):
        sub = root / f"net_{kind}"
        sub.mkdir(parents=True, exist_ok=True)
        for name, lines in demo_net_snapshot(kind).items():
            (sub / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
        written.append(f"{sub.name}/  (route, ipv6_route, if_inet6, tcp, tcp6, udp, udp6, resolv.conf)")
    for kind in ("healthy", "stuck_bit"):
        path = root / f"trng_{kind}.bin"
        path.write_bytes(demo_rng(kind, 65536))
        written.append(f"{path.name}  (65536 bytes)")
    print(f"[OK] {TOOL} fixtures written to {root}/")
    for w in written:
        print(f"     {w}")
    return EXIT_PASS


# =============================================================================
# Orchestration
# =============================================================================

def build_report(rng: Optional[RngHealthResult], net: Optional[NetIsolationResult], label: str) -> Dict[str, Any]:
    records = []
    checks: List[Check] = []
    if net is not None:
        records.append({"kind": "net_isolation", "evidence_scope": "host_state_snapshot", **asdict(net)})
        checks += [Check(**c) for c in net.checks]
    if rng is not None:
        records.append({"kind": "rng_health", "evidence_scope": "sample_health_screen", **asdict(rng)})
        checks += [Check(**c) for c in rng.checks]
    fails = [c.name for c in checks if c.status == "FAIL"]
    warns = [c.name for c in checks if c.status == "WARN"]
    verdict = "FAIL" if fails else "PASS"
    return seal_report(records, verdict, {"label": label, "failed_checks": fails, "warnings": warns,
                                          "checks_total": len(checks)})


def report_checks(report: Dict[str, Any]) -> List[Check]:
    out: List[Check] = []
    for step in report["chain"]:
        out += [Check(**c) for c in step["payload"].get("checks", [])]
    return out


def emit(report: Dict[str, Any], args: argparse.Namespace, title: str) -> int:
    if args.out:
        write_json_atomic(args.out, report)
    db_info = persist_sqlite(args.sqlite, report, args.label) if args.sqlite else None
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_checks(title, report_checks(report), report["verdict"], report["head_hash"], args.out))
        if db_info:
            print(f"  sqlite: run #{db_info['run_id']} stored (label={db_info['label']}); last "
                  f"{db_info['recent_runs']} runs for this label: {db_info['recent_pass']} PASS / "
                  f"{db_info['recent_fail']} FAIL")
    return EXIT_PASS if report["verdict"] == "PASS" else EXIT_FAIL


def run_self_test() -> int:
    healthy = demo_rng("healthy")

    def c_healthy() -> str:
        r = evaluate_rng_bytes(healthy, "drbg_control")
        expect(r.passed, f"healthy control rejected: {r.checks}")
        return f"H_mcv={r.min_entropy_mcv_bits} b/B, z={r.monobit_z:+.2f}"

    def c_low_nibble() -> str:
        r = evaluate_rng_bytes(demo_rng("low_nibble"), "low_nibble_control")
        expect(not r.passed and r.min_entropy_mcv_bits < H_CLAIM_BITS, "4-bit source not rejected by MCV")
        return f"H_mcv={r.min_entropy_mcv_bits} b/B rejected"

    def c_stuck_bit() -> str:
        r = evaluate_rng_bytes(demo_rng("stuck_bit"), "stuck_bit_control")
        expect(not r.passed and abs(r.monobit_z) > MONOBIT_Z_MAX, "stuck-bit source not rejected by monobit")
        return f"ones={r.ones_ratio}, z={r.monobit_z:+.1f} rejected"

    def c_rct() -> str:
        burst = healthy[:5000] + bytes([0xA5]) * 6 + healthy[5006:]
        r = evaluate_rng_bytes(burst, "rct_control")
        failed = {c["name"] for c in r.checks if c["status"] == "FAIL"}
        expect(failed == {"rng.repetition_count"}, f"6-byte stuck burst: expected only RCT to fire, got {failed}")
        return f"6x 0xA5 burst caught by RCT only (cutoff {r.rct_cutoff})"

    def c_short() -> str:
        try:
            evaluate_rng_bytes(healthy[:100], "short")
        except InputError:
            return "100-byte sample refused (exit 2 path)"
        raise SelfTestError("undersized sample was accepted")

    def c_net_clean() -> str:
        r = inspect_net(dict(demo_net_snapshot("isolated")), expect_isolated=True)
        expect(r.passed, f"isolated snapshot rejected: {r.checks}")
        return "no default route, loopback DNS, no chatty UDP"

    def c_net_leaky() -> str:
        r = inspect_net(dict(demo_net_snapshot("untrusted_lan")), expect_isolated=True)
        failed = {c["name"] for c in r.checks if c["status"] == "FAIL"}
        want = {"net.default_route_v4", "net.default_route_v6", "net.global_ipv6_addrs",
                "net.dns_loopback_only", "net.chatty_udp_listeners"}
        expect(failed == want, f"leaky snapshot: expected {sorted(want)}, got {sorted(failed)}")
        expect(r.default_routes_v4[0]["gateway"] == "192.168.1.1", "little-endian gateway decode broken")
        expect(r.global_ipv6_addrs[0]["eui64_mac_derived"], "EUI-64 detection broken")
        return f"{len(failed)} leak classes detected, gw=192.168.1.1"

    def c_net_missing() -> str:
        snapshot = demo_net_snapshot("isolated")
        for name in snapshot:
            partial = {key: lines for key, lines in snapshot.items() if key != name}
            isolated = inspect_net(partial, expect_isolated=True)
            inventory = inspect_net(partial, expect_isolated=False)
            expect(not isolated.passed and isolated.sources_missing == [name], f"{name}: incomplete capture passed")
            expect(inventory.passed, f"{name}: partial inventory failed")
        return "each missing source fails isolation and permits partial inventory"

    def c_net_malformed() -> str:
        snapshot = demo_net_snapshot("isolated")
        for name, lines in (("udp6", []), ("route", [_ROUTE_HDR, "truncated"]),
                            ("resolv.conf", ["nameserver invalid"])):
            try:
                inspect_net({**snapshot, name: lines}, expect_isolated=True)
            except InputError as exc:
                expect(f"{name} line " in str(exc), f"{name}: missing line number")
            else:
                raise SelfTestError(f"{name}: malformed source was accepted")
        return "empty socket file, truncated route and malformed resolver refused"

    def c_chain() -> str:
        rep = build_report(evaluate_rng_bytes(healthy, "drbg"), None, "self-test")
        expect(not verify_report_dict(json.loads(json.dumps(rep))), "fresh report failed verification")
        tampered = json.loads(json.dumps(rep))
        tampered["chain"][1]["payload"]["min_entropy_mcv_bits"] = 7.99
        expect(bool(verify_report_dict(tampered)), "payload tampering not detected")
        flipped = json.loads(json.dumps(rep))
        flipped["verdict"] = "FAIL" if rep["verdict"] == "PASS" else "PASS"
        expect(bool(verify_report_dict(flipped)), "top-level verdict flip not detected")
        return "intact chain verified, 2 tamper controls caught"

    return run_controls([
        ("healthy DRBG sample accepted", c_healthy),
        ("4-bit degraded source rejected (MCV)", c_low_nibble),
        ("stuck-bit source rejected (monobit/Shannon)", c_stuck_bit),
        ("transient stuck burst rejected (RCT)", c_rct),
        ("undersized RNG sample refused", c_short),
        ("isolated /proc/net snapshot accepted", c_net_clean),
        ("untrusted-LAN /proc/net snapshot rejected", c_net_leaky),
        ("missing /proc/net handled (non-Linux host)", c_net_missing),
        ("malformed network snapshots refused", c_net_malformed),
        ("SHA-256 report chain verify + tamper detection", c_chain),
    ])


EPILOG = """\
examples:
  # built-in calibration (positive + negative controls), < 2 s
  python3 scripts/f1_subsys_validate.py --self-test

  # no hardware? run a realistic scenario end to end
  python3 scripts/f1_subsys_validate.py --demo untrusted-lan-leak

  # pre-engagement leak check on the device itself
  python3 scripts/f1_subsys_validate.py --check net --expect-isolated

  # cold-boot RNG sample screening with a HIL regression log
  python3 scripts/f1_subsys_validate.py --check rng --rng-source /dev/hwrng \\
      --sample-bytes 65536 --label board-07 --sqlite hil/f1_runs.sqlite --out hil/trng.json

  # re-verify a sealed report offline
  python3 scripts/f1_subsys_validate.py --verify-report hil/trng.json

exit codes: 0 = pass, 1 = validation failure, 2 = CLI or input error
"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="f1_subsys_validate.py",
        description="Flipper One subsystem validation: /proc/net isolation and hardware RNG sample screening "
                    "(inspired by NIST SP 800-90B), sealed into a SHA-256 hash-chained report.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true", help="run built-in calibration controls and exit")
    mode.add_argument("--demo", choices=sorted(DEMO_SCENARIOS),
                      help="run a realistic synthetic scenario (implies --expect-isolated)")
    mode.add_argument("--write-demo-fixtures", metavar="DIR",
                      help="write sample /proc/net snapshots and TRNG dumps to DIR")
    mode.add_argument("--verify-report", metavar="FILE", help="verify the SHA-256 hash chain of a report and exit")
    ap.add_argument("--check", choices=["all", "net", "rng"], default="all",
                    help="subsystems to validate (default: all)")
    ap.add_argument("--rng-source", default="/dev/hwrng",
                    help="TRNG device or captured dump (default: /dev/hwrng)")
    ap.add_argument("--sample-bytes", type=int, default=DEFAULT_SAMPLE_BYTES,
                    help=f"bytes to sample, {MIN_SAMPLE_BYTES}..{MAX_SAMPLE_BYTES} (default: {DEFAULT_SAMPLE_BYTES})")
    ap.add_argument("--read-timeout", type=float, default=10.0,
                    help="seconds allowed to collect the sample (default: 10)")
    ap.add_argument("--net-snapshot", metavar="DIR",
                    help="read route/ipv6_route/if_inet6/tcp*/udp*/resolv.conf from DIR instead of the live host")
    ap.add_argument("--expect-isolated", action="store_true",
                    help="enforce: no default routes, no global IPv6, loopback-only DNS, no chatty UDP responders")
    ap.add_argument("--label", default="default",
                    help="run label stored in the report and SQLite log (e.g. a board serial)")
    ap.add_argument("--sqlite", metavar="DB", help="append the sealed report to a SQLite HIL regression log")
    ap.add_argument("--out", metavar="FILE", help="write the sealed JSON report to FILE")
    ap.add_argument("--json", action="store_true", help="print the full JSON report instead of the text summary")
    return ap


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.self_test:
            return run_self_test()
        if args.verify_report:
            return cmd_verify_report(args.verify_report)
        if args.write_demo_fixtures:
            return write_demo_fixtures(args.write_demo_fixtures)
        if not MIN_SAMPLE_BYTES <= args.sample_bytes <= MAX_SAMPLE_BYTES:
            raise InputError(f"--sample-bytes must be within {MIN_SAMPLE_BYTES}..{MAX_SAMPLE_BYTES}")
        if not 0 < args.read_timeout <= 600:
            raise InputError("--read-timeout must be within (0, 600] seconds")
        if args.demo:
            net_kind, rng_kind = DEMO_SCENARIOS[args.demo]
            net = inspect_net(dict(demo_net_snapshot(net_kind)), expect_isolated=True)
            rng = evaluate_rng_bytes(demo_rng(rng_kind, args.sample_bytes), f"demo:{rng_kind}")
            return emit(build_report(rng, net, args.label), args, f"demo '{args.demo}'")
        net: Optional[NetIsolationResult] = None
        rng: Optional[RngHealthResult] = None
        if args.check in ("all", "net"):
            net = inspect_net(load_net_sources(args.net_snapshot), args.expect_isolated)
        if args.check in ("all", "rng"):
            raw = read_rng_source(args.rng_source, args.sample_bytes, args.read_timeout)
            rng = evaluate_rng_bytes(raw, args.rng_source)
        title = {"all": "network isolation + TRNG health", "net": "network isolation",
                 "rng": "TRNG health"}[args.check]
        return emit(build_report(rng, net, args.label), args, title)
    except (InputError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())

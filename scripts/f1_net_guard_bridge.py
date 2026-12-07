#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Flipper One Field Validation Toolkit contributors
"""
f1_net_guard_bridge.py
======================
Declarative dual-Ethernet profiles, offline nftables auditor, and cgroups v2
quota builder for Flipper One (RK3576, eth0/eth1 via RTL8211F-CG PHYs).

Profiles
  l2-passive  "Ghost inline tap": eth0 <-> eth1 transparent bridge with zero
              host IPv4/IPv6 addresses, no ARP/NDP/MLD, no STP BPDUs, and an
              nftables host-silence ruleset (bridge/arp/inet output drop).
              802.1X (EAPOL) and LLDP frames from the downstream device are
              forwarded so NAC and LLDP-MED voice VLANs keep working.
  leak-guard  "Fail-closed field gateway": a client on the LAN port (eth1) can
              only egress through an authorised tunnel (wg0/tun0). Atomic
              nftables policy drop on input/forward/output, IPv6 forward drop,
              tunnel-only masquerade, and a pinned underlay (WireGuard fwmark
              or a single endpoint) so the tunnel itself can come up.

Safety model
  The tool NEVER modifies kernel state. It renders a reviewable plan (dry-run
  is the default and only behaviour), can write that plan as a shell script
  for the operator to run (--emit-script), and statically audits rulesets and
  cgroup directories offline (--audit-ruleset, --audit-cgroup).

Exit codes: 0 = pass, 1 = audit failure, 2 = CLI or input error.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import platform
import re
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

TOOL = "f1_net_guard_bridge"
TOOL_VERSION = "2.0.1"
SCHEMA = "f1.net.guard_bridge.v2"

EXIT_PASS, EXIT_FAIL, EXIT_USAGE = 0, 1, 2
GENESIS_HASH = "0" * 64

IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")   # IFNAMSIZ - 1, no shell/nft metacharacters
WG_DEFAULT_FWMARK = 0xCA6C                                   # wg-quick convention
CGROUP_PERIOD_US = 100_000
# Bridge group_fwd_mask bits: 0x0008 = 01:80:C2:00:00:03 (802.1X EAPOL), 0x4000 = ...:0E (LLDP)
GROUP_FWD_EAPOL_LLDP = 0x4008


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
# Input validation
# =============================================================================

def validate_iface(name: str, what: str = "interface") -> str:
    if not isinstance(name, str) or not IFACE_RE.match(name):
        raise InputError(f"invalid {what} name {name!r}: 1-15 chars of [A-Za-z0-9_.-], starting alphanumeric")
    return name


def distinct(**names: str) -> None:
    seen: Dict[str, str] = {}
    for role, name in names.items():
        if name in seen:
            raise InputError(f"{role} and {seen[name]} must be different interfaces (both are {name!r})")
        seen[name] = role


def parse_endpoint(text: str) -> Tuple[str, int]:
    host, sep, port_s = text.rpartition(":")
    if not sep:
        raise InputError(f"--underlay-endpoint must be IPV4:PORT, got {text!r}")
    try:
        ip = ipaddress.IPv4Address(host)
        port = int(port_s)
    except ValueError:
        raise InputError(f"--underlay-endpoint must be IPV4:PORT (literal IPv4, no DNS), got {text!r}") from None
    if not 1 <= port <= 65535:
        raise InputError(f"underlay port out of range: {port}")
    return str(ip), port


def parse_fwmark(text: str) -> int:
    try:
        value = int(text, 0)
    except ValueError:
        raise InputError(f"--underlay-fwmark must be an integer (e.g. 0xca6c), got {text!r}") from None
    if not 1 <= value <= 0xFFFFFFFF:
        raise InputError("--underlay-fwmark must be within 1..0xffffffff")
    return value


# =============================================================================
# Profile builders
# =============================================================================

def _nft_replace_table(family: str, name: str, body: str) -> str:
    """Idempotent, atomic table replacement: create-if-missing, delete, recreate (one nft -f transaction)."""
    return f"table {family} {name}\ndelete table {family} {name}\ntable {family} {name} {{\n{body}}}\n"


def build_l2_passive_plan(eth_a: str = "eth0", eth_b: str = "eth1", bridge: str = "br_diag0",
                          forward_link_local: bool = True) -> Dict[str, Any]:
    eth_a, eth_b, bridge = validate_iface(eth_a), validate_iface(eth_b), validate_iface(bridge, "bridge")
    distinct(eth_a=eth_a, eth_b=eth_b, bridge=bridge)
    ports = f'{{ "{eth_a}", "{eth_b}" }}'
    nft = (
        "# Flipper One l2-passive host-silence ruleset (atomic: apply with nft -f)\n"
        + _nft_replace_table("bridge", "f1_l2_silent",
                             "    chain output {\n"
                             "        type filter hook output priority 0; policy accept;\n"
                             f"        oifname {ports} counter drop\n"
                             "    }\n"
                             "    chain forward {\n"
                             "        type filter hook forward priority 0; policy accept;\n"
                             "    }\n")
        + _nft_replace_table("arp", "f1_arp_silent",
                             "    chain output {\n"
                             "        type filter hook output priority 0; policy accept;\n"
                             f'        oifname {{ "{bridge}", "{eth_a}", "{eth_b}" }} counter drop\n'
                             "    }\n")
        + _nft_replace_table("inet", "f1_host_silent",
                             "    chain output {\n"
                             "        type filter hook output priority 0; policy accept;\n"
                             f'        oifname {{ "{bridge}", "{eth_a}", "{eth_b}" }} counter drop\n'
                             "    }\n")
    )
    fwd_mask = f" group_fwd_mask 0x{GROUP_FWD_EAPOL_LLDP:x}" if forward_link_local else ""
    steps = [
        "nft -f f1_l2_passive.nft                                  # silence first: nothing can leak during bring-up",
        "sysctl -q -w net.ipv6.conf.default.disable_ipv6=1         # bridge is born without IPv6 (no DAD/RS/MLD)",
        f"sysctl -q -w net.ipv6.conf.{eth_a}.disable_ipv6=1",
        f"sysctl -q -w net.ipv6.conf.{eth_b}.disable_ipv6=1",
        "sysctl -q -e -w net.bridge.bridge-nf-call-iptables=0      # bridged frames bypass L3 hooks (if br_netfilter loaded)",
        "sysctl -q -e -w net.bridge.bridge-nf-call-ip6tables=0",
        "sysctl -q -e -w net.bridge.bridge-nf-call-arptables=0",
        f"ip link set dev {eth_a} down",
        f"ip link set dev {eth_b} down",
        f"ip addr flush dev {eth_a}",
        f"ip addr flush dev {eth_b}",
        f"ip link add name {bridge} type bridge stp_state 0 forward_delay 0 mcast_snooping 0{fwd_mask}",
        f"ip link set dev {eth_a} master {bridge} arp off multicast off",
        f"ip link set dev {eth_b} master {bridge} arp off multicast off",
        f"ip link set dev {bridge} arp off multicast off up",
        f"ip link set dev {eth_a} up",
        f"ip link set dev {eth_b} up",
    ]
    preflight = [
        "ss -0 -p                                                  # AF_PACKET users (lldpd, dhclient, avahi) bypass nftables output hooks",
        f"ip -br addr show dev {eth_a}; ip -br addr show dev {eth_b}".ljust(58) + " # expect no addresses",
        "nft list table bridge f1_l2_silent                        # counters must stay at 0 while tapping",
    ]
    teardown = [
        f"ip link set dev {eth_a} nomaster",
        f"ip link set dev {eth_b} nomaster",
        f"ip link del {bridge}",
        "nft delete table bridge f1_l2_silent",
        "nft delete table arp f1_arp_silent",
        "nft delete table inet f1_host_silent",
        "sysctl -q -w net.ipv6.conf.default.disable_ipv6=0",
    ]
    return {"profile": "l2-passive", "interfaces": {"eth_a": eth_a, "eth_b": eth_b, "bridge": bridge},
            "forward_eapol_lldp": forward_link_local, "nft_file": "f1_l2_passive.nft",
            "steps": steps, "preflight": preflight, "teardown": teardown, "nftables": nft}


def build_leak_guard_plan(lan: str = "eth1", wan: str = "eth0", tunnel: str = "wg0",
                          endpoint: Optional[Tuple[str, int]] = None, underlay_proto: str = "udp",
                          fwmark: int = WG_DEFAULT_FWMARK) -> Dict[str, Any]:
    lan, wan, tunnel = validate_iface(lan, "LAN"), validate_iface(wan, "WAN"), validate_iface(tunnel, "tunnel")
    distinct(lan_iface=lan, wan_iface=wan, tunnel_iface=tunnel)
    if underlay_proto not in ("udp", "tcp"):
        raise InputError("--underlay-proto must be udp or tcp")
    if endpoint:
        underlay_rule = f'oifname "{wan}" ip daddr {endpoint[0]} {underlay_proto} dport {endpoint[1]} accept'
        underlay_desc = f"{endpoint[0]}:{endpoint[1]}/{underlay_proto} on {wan}"
    else:
        underlay_rule = f'oifname "{wan}" meta mark 0x{fwmark:08x} accept'
        underlay_desc = f"fwmark 0x{fwmark:x} on {wan}"
    body = (
        "    chain input {\n"
        "        type filter hook input priority 0; policy drop;\n"
        '        iifname "lo" accept\n'
        "        ct state established,related accept\n"
        f'        iifname "{lan}" udp dport {{ 53, 67 }} accept\n'
        f'        iifname "{lan}" tcp dport 53 accept\n'
        "    }\n"
        "    chain forward {\n"
        "        type filter hook forward priority 0; policy drop;\n"
        "        meta nfproto ipv6 counter drop\n"
        "        tcp flags syn tcp option maxseg size set rt mtu\n"
        f'        iifname "{lan}" oifname "{tunnel}" accept\n'
        f'        iifname "{tunnel}" oifname "{lan}" ct state established,related accept\n'
        "    }\n"
        "    chain output {\n"
        "        type filter hook output priority 0; policy drop;\n"
        '        oifname "lo" accept\n'
        "        ct state established,related accept\n"
        f'        oifname "{tunnel}" accept\n'
        f"        {underlay_rule}\n"
        f'        oifname "{lan}" udp sport 67 udp dport 68 accept\n'
        "    }\n"
        "    chain postrouting {\n"
        "        type nat hook postrouting priority 100; policy accept;\n"
        f'        oifname "{tunnel}" masquerade\n'
        "    }\n"
    )
    nft = "# Flipper One leak-guard fail-closed gateway (atomic: apply with nft -f)\n" + \
        _nft_replace_table("inet", "f1_leak_guard", body)
    steps = ["nft -f f1_leak_guard.nft                                  # fail-closed BEFORE forwarding is enabled",
             f"sysctl -q -w net.ipv6.conf.{lan}.disable_ipv6=1",
             "sysctl -q -w net.ipv6.conf.all.forwarding=0"]
    if not endpoint and tunnel.startswith("wg"):
        steps.append(f"wg set {tunnel} fwmark 0x{fwmark:x}".ljust(58) + " # mark the WireGuard underlay")
    steps.append("sysctl -q -w net.ipv4.ip_forward=1                        # last step")
    teardown = ["sysctl -q -w net.ipv4.ip_forward=0                        # stop forwarding first",
                "nft delete table inet f1_leak_guard"]
    return {"profile": "leak-guard", "interfaces": {"lan": lan, "wan": wan, "tunnel": tunnel},
            "underlay": underlay_desc, "nft_file": "f1_leak_guard.nft", "steps": steps,
            "preflight": [f"wg show {tunnel}" if tunnel.startswith("wg") else f"ip -br link show dev {tunnel}",
                          "nft list table inet f1_leak_guard"],
            "teardown": teardown, "nftables": nft}


@dataclass
class CgroupV2QuotaSpec:
    group: str
    cpu_quota_us: int
    cpu_period_us: int
    memory_high_bytes: int
    swap_max_bytes: int

    @property
    def cpu_max_line(self) -> str:
        return f"{self.cpu_quota_us} {self.cpu_period_us}"


def build_cgroup_v2_governor(cpu_percent: int = 10, memory_high_mb: int = 256,
                             group: str = "f1_bg_telemetry") -> CgroupV2QuotaSpec:
    if not 1 <= cpu_percent <= 50:
        raise InputError("--cpu-quota-pct must be within 1..50 (percent of one CPU)")
    if not 16 <= memory_high_mb <= 4096:
        raise InputError("--memory-high-mb must be within 16..4096")
    # Integer math: float(29/100)*100000 == 28999.999..., which int() truncates to 28999.
    return CgroupV2QuotaSpec(group=validate_iface(group, "cgroup"), cpu_quota_us=cpu_percent * CGROUP_PERIOD_US // 100,
                             cpu_period_us=CGROUP_PERIOD_US, memory_high_bytes=memory_high_mb * 1024 * 1024,
                             swap_max_bytes=0)


def cgroup_plan(spec: CgroupV2QuotaSpec) -> Dict[str, Any]:
    root = f"/sys/fs/cgroup/{spec.group}"
    mb = spec.memory_high_bytes // (1024 * 1024)
    pct = spec.cpu_quota_us * 100 // spec.cpu_period_us
    return {
        **asdict(spec),
        "cpu_max": spec.cpu_max_line,
        "note": f"{pct}% of one core = {pct / 8:g}% of the 8-core RK3576",
        "cgroupfs_steps": [
            f"mkdir -p {root}",
            'echo "+cpu +memory" > /sys/fs/cgroup/cgroup.subtree_control',
            f'echo "{spec.cpu_max_line}" > {root}/cpu.max',
            f"echo {spec.memory_high_bytes} > {root}/memory.high",
            f"echo {spec.swap_max_bytes} > {root}/memory.swap.max",
            f"echo $$ > {root}/cgroup.procs                           # then exec the helper from this shell",
        ],
        "systemd_run": (f"systemd-run --scope --slice={spec.group}.slice -p CPUQuota={pct}% "
                        f"-p MemoryHigh={mb}M -p MemorySwapMax=0 -- <helper command>"),
    }


# =============================================================================
# nftables offline parser + auditors
# =============================================================================

@dataclass
class NftChain:
    family: str
    table: str
    name: str
    type: Optional[str] = None
    hook: Optional[str] = None
    priority: Optional[str] = None
    policy: str = "accept"
    rules: List[str] = field(default_factory=list)

    @property
    def ref(self) -> str:
        return f"{self.family} {self.table}/{self.name}"


_HOOK_RE = re.compile(r"type\s+(\w+)\s+hook\s+(\w+)(?:\s+devices?\s*=?\s*(?:\{[^}]*\}|\S+))?"
                      r"\s+priority\s+([^;]+);(?:\s*policy\s+(\w+)\s*;)?")


def _strip_comment(line: str) -> str:
    in_quote = False
    for i, ch in enumerate(line):
        if ch == '"':
            in_quote = not in_quote
        elif ch == "#" and not in_quote:
            return line[:i]
    return line


def parse_nft_ruleset(text: str) -> List[NftChain]:
    """Parse the multi-line format produced by `nft list ruleset` (and by this tool)."""
    chains: List[NftChain] = []
    stack: List[List[Any]] = []          # ["table", family, name] | ["chain", NftChain] | ["block", depth]
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = _strip_comment(raw).strip()
        if not line:
            continue
        if stack and stack[-1][0] == "block":
            stack[-1][1] += line.count("{") - line.count("}")
            if stack[-1][1] <= 0:
                stack.pop()
            continue
        m = re.match(r"^table\s+(\w+)\s+([\w.-]+)\s*\{$", line)
        if m:
            stack.append(["table", m.group(1), m.group(2)])
            continue
        m = re.match(r"^chain\s+([\w.-]+)\s*\{$", line)
        if m:
            if not stack or stack[-1][0] != "table":
                raise InputError(f"nft line {lineno}: chain declared outside a table")
            chain = NftChain(family=stack[-1][1], table=stack[-1][2], name=m.group(1))
            chains.append(chain)
            stack.append(["chain", chain])
            continue
        if line == "}":
            if not stack:
                raise InputError(f"nft line {lineno}: unbalanced closing brace")
            stack.pop()
            continue
        if line.endswith("{"):
            stack.append(["block", line.count("{") - line.count("}")])
            continue
        if not stack or stack[-1][0] != "chain":
            continue                      # top-level statements (flush/delete/table without body)
        chain = stack[-1][1]
        hm = _HOOK_RE.search(line)
        if line.startswith("type ") and hm:
            chain.type, chain.hook, chain.priority = hm.group(1), hm.group(2), hm.group(3).strip()
            if hm.group(4):
                chain.policy = hm.group(4)
            continue
        pm = re.match(r"^policy\s+(\w+)\s*;?$", line)
        if pm:
            chain.policy = pm.group(1)
            continue
        chain.rules.append(line)
    if stack:
        raise InputError("nft ruleset ends inside an open block (unbalanced braces)")
    return chains


def _iface_set(rule: str, kw: str) -> Optional[Set[str]]:
    """Interfaces a rule matches on (iifname/oifname); None means unconstrained (absent or negated)."""
    m = re.search(rf"\b{kw}\s+(!=\s*)?(\{{[^}}]*\}}|\"[^\"]*\"|[\w.+*-]+)", rule)
    if not m or m.group(1):
        return None
    return {a or b for a, b in re.findall(r'"([^"]*)"|([\w.+*-]+)', m.group(2).strip("{}"))}


def _ct_states(rule: str) -> Optional[Set[str]]:
    m = re.search(r"\bct state\s+(!=\s*)?(\{[^}]*\}|[\w,]+)", rule)
    if not m or m.group(1):
        return None
    return {s.strip() for s in m.group(2).strip("{}").split(",") if s.strip()}


def _verdict(rule: str) -> Optional[str]:
    for word in ("accept", "drop", "reject", "jump", "goto", "masquerade", "snat"):
        if re.search(rf"\b{word}\b", rule):
            return word
    return None


def _only_established(rule: str) -> bool:
    states = _ct_states(rule)
    return bool(states) and states <= {"established", "related"}


def _chain_drops_for(chain: NftChain, targets: Sequence[Set[str]]) -> bool:
    """True if every packet leaving via one of the target interface sets is dropped by this chain."""
    if chain.policy == "drop" and not any(_verdict(r) == "accept" for r in chain.rules):
        return True
    for rule in chain.rules:
        verdict = _verdict(rule)
        if verdict in ("accept", "jump", "goto"):
            return False
        if verdict in ("drop", "reject"):
            oif = _iface_set(rule, "oifname")
            obr = _iface_set(rule, "meta obrname")
            if any((oif and t <= oif) or (obr and t <= obr) for t in targets):
                return True
    return chain.policy == "drop"


@dataclass
class AuditResult:
    profile: str
    checks: List[Dict[str, str]]
    violations: List[str]
    passed: bool


def audit_l2_passive(chains: List[NftChain], eth_a: str, eth_b: str, bridge: str) -> AuditResult:
    ports, br = {eth_a, eth_b}, {bridge}
    out = lambda fam: [c for c in chains if c.family in fam and c.hook == "output" and c.type == "filter"]  # noqa: E731
    violations: List[str] = []
    l2 = any(_chain_drops_for(c, [ports, br]) for c in out({"bridge"}))
    arp = any(_chain_drops_for(c, [br, ports]) for c in out({"arp"}))
    ip = any(_chain_drops_for(c, [br]) for c in out({"inet"})) or (
        any(_chain_drops_for(c, [br]) for c in out({"ip"})) and any(_chain_drops_for(c, [br]) for c in out({"ip6"})))
    for c in chains:
        if c.family == "bridge" and c.hook == "forward":
            if c.policy == "drop":
                violations.append(f"{c.ref}: forward policy drop would black-hole the tapped link")
            for r in c.rules:
                if _verdict(r) in ("drop", "reject") and _iface_set(r, "iifname") is None and _iface_set(r, "oifname") is None:
                    violations.append(f"{c.ref}: unconditional '{r}' breaks transparency")
    if not l2:
        violations.append(f"no bridge-family output chain drops host frames on {sorted(ports)}")
    if not arp:
        violations.append(f"no arp-family output chain drops ARP on {bridge}")
    if not ip:
        violations.append(f"no inet output chain drops host IPv4/IPv6 on {bridge}")
    checks = [
        Check("l2.host_frames_silenced", "PASS" if l2 else "FAIL", "bridge output drop" if l2 else "missing",
              f"bridge-family output drops on {eth_a},{eth_b}"),
        Check("l2.host_arp_silenced", "PASS" if arp else "FAIL", "arp output drop" if arp else "missing",
              f"arp-family output drops on {bridge}"),
        Check("l2.host_ip_silenced", "PASS" if ip else "FAIL", "inet output drop" if ip else "missing",
              f"inet output drops on {bridge} (IPv4+IPv6)"),
        Check("l2.forwarding_transparent", "FAIL" if any("forward" in v for v in violations) else "PASS",
              "no forward drops" if not any("forward" in v for v in violations) else "forward drop found",
              "bridge forward path untouched"),
    ]
    return AuditResult("l2-passive", [asdict(c) for c in checks], violations,
                       all(c.status == "PASS" for c in checks))


def _forward_rule_ok(rule: str, lan: str, tunnel: str) -> bool:
    iif, oif = _iface_set(rule, "iifname"), _iface_set(rule, "oifname")
    if iif == {lan} and oif == {tunnel}:
        return True
    return iif == {tunnel} and oif == {lan} and _only_established(rule)


def _output_rule_ok(rule: str, lan: str, wan: str, tunnel: str) -> bool:
    oif = _iface_set(rule, "oifname")
    if _only_established(rule) or oif in ({"lo"}, {tunnel}):
        return True
    if oif == {wan}:   # underlay must be pinned to a fwmark or a single host
        if re.search(r"\bmeta mark\s+(?!!=)0x[0-9a-fA-F]+", rule):
            return True
        if re.search(r"\bip daddr\s+\d+\.\d+\.\d+\.\d+(?:/32)?(?![\d/])", rule):
            return True
    return oif == {lan} and bool(re.search(r"\budp sport 67\b", rule))


def _blocks_ipv6_before_accept(chain: NftChain) -> bool:
    for rule in chain.rules:
        if _verdict(rule) in ("accept", "jump", "goto"):
            return False
        if re.fullmatch(r"meta nfproto ipv6\s+(?:counter(?: packets \d+ bytes \d+)?\s+)?drop\s*;?", rule):
            return True
    return False


def audit_leak_guard(chains: List[NftChain], lan: str, wan: str, tunnel: str) -> AuditResult:
    violations: List[str] = []
    hook_ok: Dict[str, bool] = {}
    for hook in ("input", "forward", "output"):
        candidates = [c for c in chains if c.family == "inet" and c.type == "filter" and c.hook == hook]
        best: Optional[List[str]] = None
        for c in candidates:
            problems = []
            if c.policy != "drop":
                problems.append(f"{c.ref}: policy {c.policy} (must be drop)")
            if hook == "forward" and not _blocks_ipv6_before_accept(c):
                problems.append(f"{c.ref}: unconditional IPv6 drop required before forwarding accepts")
            for r in c.rules:
                v = _verdict(r)
                if v in ("jump", "goto"):
                    problems.append(f"{c.ref}: '{r}' cannot be audited statically")
                elif v == "accept" and hook == "forward" and not _forward_rule_ok(r, lan, tunnel):
                    problems.append(f"{c.ref}: '{r}' permits forwarding outside {lan}->{tunnel}")
                elif v == "accept" and hook == "output" and not _output_rule_ok(r, lan, wan, tunnel):
                    problems.append(f"{c.ref}: '{r}' permits un-tunnelled host egress")
            if best is None or len(problems) < len(best):
                best = problems
        if best is None:
            violations.append(f"no inet filter chain on hook {hook}")
            hook_ok[hook] = False
        else:
            violations += best
            hook_ok[hook] = not best
    fwd = [c for c in chains if c.family == "inet" and c.hook == "forward" and c.type == "filter"]
    lan_to_tun = any(_verdict(r) == "accept" and _iface_set(r, "iifname") == {lan} and _iface_set(r, "oifname") == {tunnel}
                     for c in fwd for r in c.rules)
    v6_drop = any(_blocks_ipv6_before_accept(c) for c in fwd)
    if not lan_to_tun:
        violations.append(f"no '{lan} -> {tunnel}' forward accept: LAN client has no path out")
    if not v6_drop:
        violations.append("IPv6 is not explicitly dropped on forward")
    nat_bad = [f"{c.ref}: '{r}'" for c in chains if c.type == "nat" and c.hook == "postrouting"
               for r in c.rules if _verdict(r) in ("masquerade", "snat") and _iface_set(r, "oifname") != {tunnel}]
    violations += [f"{n} translates traffic leaving a non-tunnel interface" for n in nat_bad]
    checks = [
        Check("leak.input_fail_closed", "PASS" if hook_ok["input"] else "FAIL", "policy drop" if hook_ok["input"] else "violated",
              "inet input: policy drop, auditable"),
        Check("leak.forward_fail_closed", "PASS" if hook_ok["forward"] else "FAIL",
              "policy drop" if hook_ok["forward"] else "violated", f"only {lan}->{tunnel} (+ established)"),
        Check("leak.output_fail_closed", "PASS" if hook_ok["output"] else "FAIL",
              "policy drop" if hook_ok["output"] else "violated", "lo, tunnel, pinned underlay, DHCP replies"),
        Check("leak.lan_to_tunnel_path", "PASS" if lan_to_tun else "FAIL", f"{lan}->{tunnel}" if lan_to_tun else "missing",
              "client traffic has exactly one exit"),
        Check("leak.ipv6_forward_blocked", "PASS" if v6_drop else "FAIL", "explicit drop" if v6_drop else "missing",
              "unconditional IPv6 drop before forwarding accepts"),
        Check("leak.nat_tunnel_only", "PASS" if not nat_bad else "FAIL", f"{len(nat_bad)} bad rule(s)",
              f"masquerade only on {tunnel}"),
    ]
    return AuditResult("leak-guard", [asdict(c) for c in checks], violations,
                       all(c.status == "PASS" for c in checks))


def audit_cgroup_dir(directory: str, spec: CgroupV2QuotaSpec) -> AuditResult:
    base = Path(directory)
    if not base.is_dir():
        raise InputError(f"--audit-cgroup is not a directory: {directory}")

    def read(name: str) -> Optional[str]:
        try:
            return (base / name).read_text(encoding="utf-8").strip()
        except OSError:
            return None

    violations: List[str] = []
    cpu = read("cpu.max")
    swap = read("memory.swap.max")
    high = read("memory.high")
    cpu_ok = False
    if cpu:
        parts = cpu.split()
        if len(parts) == 2 and parts[0] != "max" and parts[0].isdigit() and parts[1].isdigit() and int(parts[1]) > 0:
            cpu_ok = int(parts[0]) * spec.cpu_period_us <= spec.cpu_quota_us * int(parts[1])
    if not cpu_ok:
        violations.append(f"cpu.max is {cpu!r}; expected a ratio <= {spec.cpu_max_line}")
    swap_ok = swap == "0"
    if not swap_ok:
        violations.append(f"memory.swap.max is {swap!r}; expected '0' (flash wear, latency jitter)")
    high_ok = bool(high and high.isdigit() and int(high) <= spec.memory_high_bytes)
    if not high_ok:
        violations.append(f"memory.high is {high!r}; expected <= {spec.memory_high_bytes}")
    checks = [
        Check("cgroup.cpu_max", "PASS" if cpu_ok else "FAIL", repr(cpu), f"<= {spec.cpu_max_line}"),
        Check("cgroup.memory_swap_max", "PASS" if swap_ok else "FAIL", repr(swap), "== '0'"),
        Check("cgroup.memory_high", "PASS" if high_ok else "FAIL", repr(high), f"<= {spec.memory_high_bytes}"),
    ]
    return AuditResult("cgroup-v2", [asdict(c) for c in checks], violations, cpu_ok and swap_ok and high_ok)


# =============================================================================
# Fixtures: `nft list ruleset`-style dumps as an operator would export them
# =============================================================================

def to_list_style(nft_text: str) -> str:
    """Render our ruleset the way `nft list ruleset` prints it (tabs, named priorities, counters)."""
    out = []
    for line in nft_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or re.match(r"^(delete )?table \w+ [\w.-]+$", s):
            continue
        depth = (len(line) - len(line.lstrip(" "))) // 4
        s = s.replace("priority 0;", "priority filter;").replace("priority 100;", "priority srcnat;")
        s = s.replace("counter drop", "counter packets 0 bytes 0 drop")
        out.append("\t" * depth + s)
    return "\n".join(out) + "\n"


def tampered_leak_guard(nft_list_text: str, lan: str = "eth1", wan: str = "eth0") -> str:
    """Operator 'debug convenience' edits that silently break fail-closed behaviour."""
    text = nft_list_text.replace(
        f'\t\tiifname "{lan}" oifname',
        f'\t\tiifname "{lan}" oifname "{wan}" accept\n\t\tiifname "{lan}" oifname', 1)
    return text.replace('\t\toifname "lo" accept\n', f'\t\toifname "lo" accept\n\t\toifname "{wan}" accept\n', 1)


def write_demo_fixtures(directory: str) -> int:
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    good = to_list_style(build_leak_guard_plan()["nftables"])
    files = {
        "nft_leak_guard_ok.txt": good,
        "nft_leak_guard_tampered.txt": tampered_leak_guard(good),
        "nft_l2_passive_ok.txt": to_list_style(build_l2_passive_plan()["nftables"]),
    }
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    spec = build_cgroup_v2_governor()
    for name, values in {"cgroup_ok": (spec.cpu_max_line, str(spec.memory_high_bytes), "0"),
                         "cgroup_drifted": ("max 100000", str(spec.memory_high_bytes), "max")}.items():
        d = root / name
        d.mkdir(exist_ok=True)
        for fname, val in zip(("cpu.max", "memory.high", "memory.swap.max"), values):
            (d / fname).write_text(val + "\n", encoding="utf-8")
    print(f"[OK] {TOOL} fixtures written to {root}/")
    for name in [*files, "cgroup_ok/", "cgroup_drifted/"]:
        print(f"     {name}")
    return EXIT_PASS


# =============================================================================
# Orchestration
# =============================================================================

def render_script(plan: Dict[str, Any], cg: Dict[str, Any]) -> str:
    lines = ["#!/bin/sh",
             f"# Generated by {TOOL} {TOOL_VERSION} -- profile {plan['profile']}. REVIEW BEFORE RUNNING AS ROOT.",
             "# Teardown:"] + [f"#   {t}" for t in plan["teardown"]] + ["set -eu", ""]
    for step in plan["steps"]:
        cmd = step.split("  #")[0].rstrip()
        if cmd.startswith("nft -f "):
            lines += ["nft -f - <<'F1_NFT'", plan["nftables"].rstrip(), "F1_NFT"]
        else:
            lines.append(cmd)
    lines += ["", "# cgroups v2 quota for background helpers (" + cg["note"] + ")"]
    lines += [s.split("  #")[0].rstrip() for s in cg["cgroupfs_steps"][:-1]]
    lines += [f"echo 'plan applied: {plan['profile']}'", ""]
    return "\n".join(lines)


def build_and_audit(args: argparse.Namespace) -> Tuple[Dict[str, Any], AuditResult]:
    if args.profile == "l2-passive":
        plan = build_l2_passive_plan(args.eth_a, args.eth_b, args.bridge, not args.no_forward_link_local)
        audit = audit_l2_passive(parse_nft_ruleset(plan["nftables"]), args.eth_a, args.eth_b, args.bridge)
    else:
        endpoint = parse_endpoint(args.underlay_endpoint) if args.underlay_endpoint else None
        plan = build_leak_guard_plan(args.lan_iface, args.wan_iface, args.tunnel_iface, endpoint,
                                     args.underlay_proto, parse_fwmark(args.underlay_fwmark))
        audit = audit_leak_guard(parse_nft_ruleset(plan["nftables"]), args.lan_iface, args.wan_iface, args.tunnel_iface)
    return plan, audit


def finish(records: List[Dict[str, Any]], audits: List[AuditResult], args: argparse.Namespace,
           title: str, plan: Optional[Dict[str, Any]] = None) -> int:
    checks = [Check(**c) for a in audits for c in a.checks]
    violations = [v for a in audits for v in a.violations]
    verdict = "PASS" if all(a.passed for a in audits) else "FAIL"
    scope = "cgroup_settings" if args.audit_cgroup else "static_ruleset"
    report = seal_report(records + [{"kind": "audit", **asdict(a)} for a in audits], verdict,
                         {"violations": violations, "checks_total": len(checks), "evidence_scope": scope})
    if args.out:
        write_json_atomic(args.out, report)
    if args.json:
        print(json.dumps(report, indent=2))
        return EXIT_PASS if verdict == "PASS" else EXIT_FAIL
    print(render_checks(title, checks, verdict, report["head_hash"], args.out))
    if scope == "static_ruleset":
        print("  Evidence: static ruleset checks. Packet behavior requires capture on the test bench.")
    for v in violations:
        print(f"  ! {v}")
    if plan is not None:
        print(f"\n  Plan ({plan['profile']}, dry-run: nothing was applied). Apply order:")
        for i, step in enumerate(plan["steps"], 1):
            print(f"   {i:>2}. {step}")
        print("  Preflight / verification:")
        for step in plan["preflight"]:
            print(f"     - {step}")
        cg = next((r for r in records if r.get("kind") == "cgroup_v2"), None)
        if cg:
            print(f"  cgroups v2: cpu.max=\"{cg['cpu_max']}\" memory.high={cg['memory_high_bytes']} "
                  f"memory.swap.max={cg['swap_max_bytes']}  ({cg['note']})")
            print(f"     systemd: {cg['systemd_run']}")
        if args.show_nft:
            print("\n" + plan["nftables"])
        else:
            print("  (add --show-nft to print the ruleset, --emit-script FILE to write a reviewable script)")
    return EXIT_PASS if verdict == "PASS" else EXIT_FAIL


def cmd_plan(args: argparse.Namespace) -> int:
    plan, audit = build_and_audit(args)
    cg = cgroup_plan(build_cgroup_v2_governor(args.cpu_quota_pct, args.memory_high_mb))
    if args.emit_script:
        write_text_atomic(args.emit_script, render_script(plan, cg), mode=0o750)
        print(f"[OK] reviewable script written to {args.emit_script} (not executed)")
    return finish([{"kind": "plan", **plan}, {"kind": "cgroup_v2", **cg}], [audit], args,
                  f"{plan['profile']} plan + static audit", plan)


def cmd_audit_ruleset(args: argparse.Namespace) -> int:
    try:
        text = Path(args.audit_ruleset).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        raise InputError(f"{args.audit_ruleset}: invalid UTF-8") from None
    except OSError as exc:
        raise InputError(f"cannot read ruleset {args.audit_ruleset}: {exc.strerror}") from None
    chains = parse_nft_ruleset(text)
    if not chains:
        raise InputError(f"{args.audit_ruleset}: no nftables chains found (expected `nft list ruleset` output)")
    if args.profile == "l2-passive":
        audit = audit_l2_passive(chains, validate_iface(args.eth_a), validate_iface(args.eth_b), validate_iface(args.bridge))
    else:
        audit = audit_leak_guard(chains, validate_iface(args.lan_iface), validate_iface(args.wan_iface),
                                 validate_iface(args.tunnel_iface))
    record = {"kind": "ruleset_input", "path_name": Path(args.audit_ruleset).name,
              "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(), "chains": len(chains)}
    return finish([record], [audit], args, f"offline {audit.profile} ruleset audit")


def cmd_audit_cgroup(args: argparse.Namespace) -> int:
    spec = build_cgroup_v2_governor(args.cpu_quota_pct, args.memory_high_mb)
    audit = audit_cgroup_dir(args.audit_cgroup, spec)
    return finish([{"kind": "cgroup_v2_expected", **cgroup_plan(spec)}], [audit], args, "cgroup v2 quota audit")


def cmd_demo(args: argparse.Namespace) -> int:
    if args.demo == "ghost-tap":
        args.profile = "l2-passive"
        return cmd_plan(args)
    if args.demo == "field-gateway":
        args.profile, args.tunnel_iface = "leak-guard", "wg0"
        return cmd_plan(args)
    good = to_list_style(build_leak_guard_plan()["nftables"])
    chains = parse_nft_ruleset(tampered_leak_guard(good))
    audit = audit_leak_guard(chains, "eth1", "eth0", "wg0")
    return finish([{"kind": "ruleset_input", "path_name": "demo:tampered", "chains": len(chains)}], [audit], args,
                  "demo 'tampered-gateway' (operator debug rules left in place)")


def run_self_test() -> int:
    l2 = build_l2_passive_plan()
    lg = build_leak_guard_plan()
    lg_list = to_list_style(lg["nftables"])

    def c_l2() -> str:
        a = audit_l2_passive(parse_nft_ruleset(l2["nftables"]), "eth0", "eth1", "br_diag0")
        expect(a.passed, f"l2-passive plan failed its own audit: {a.violations}")
        expect("group_fwd_mask 0x4008" in " ".join(l2["steps"]), "EAPOL/LLDP forwarding mask missing")
        expect(l2["steps"][0].startswith("nft -f"), "silence ruleset must be applied before link-up")
        return "bridge/arp/inet output drops, forward untouched"

    def c_l2_bad() -> str:
        broken = l2["nftables"].replace('oifname { "eth0", "eth1" } counter drop', "counter")
        broken = broken.replace("hook forward priority 0; policy accept;", "hook forward priority 0; policy drop;")
        a = audit_l2_passive(parse_nft_ruleset(broken), "eth0", "eth1", "br_diag0")
        expect(not a.passed and len(a.violations) >= 2, f"tampered l2 ruleset not rejected: {a.violations}")
        return f"{len(a.violations)} violations (host frames + black-hole)"

    def c_lg() -> str:
        for variant in (lg, build_leak_guard_plan(endpoint=("203.0.113.10", 51820)),
                        build_leak_guard_plan(tunnel="tun0", endpoint=("203.0.113.10", 1194), underlay_proto="tcp")):
            a = audit_leak_guard(parse_nft_ruleset(variant["nftables"]), "eth1", "eth0",
                                 variant["interfaces"]["tunnel"])
            expect(a.passed, f"leak-guard variant failed its own audit: {a.violations}")
        return "fwmark, wg endpoint and tun0/tcp variants"

    def c_list_style() -> str:
        a = audit_leak_guard(parse_nft_ruleset(lg_list), "eth1", "eth0", "wg0")
        expect(a.passed, f"`nft list ruleset` format not understood: {a.violations}")
        return "named priorities + counters parsed"

    def c_tampered() -> str:
        a = audit_leak_guard(parse_nft_ruleset(tampered_leak_guard(lg_list)), "eth1", "eth0", "wg0")
        expect(not a.passed and len(a.violations) == 2, f"expected 2 violations, got {a.violations}")
        flipped = lg_list.replace("hook forward priority filter; policy drop;", "hook forward priority filter; policy accept;")
        b = audit_leak_guard(parse_nft_ruleset(flipped), "eth1", "eth0", "wg0")
        expect(not b.passed, "forward policy accept not detected")
        c = audit_leak_guard(parse_nft_ruleset(lg_list.replace("\t\tmeta nfproto ipv6", "\t\t#meta nfproto ipv6")),
                             "eth1", "eth0", "wg0")
        expect(not c.passed, "missing IPv6 forward drop not detected")
        return "WAN accept, policy flip, IPv6 bypass caught"

    def c_inputs() -> str:
        for bad in ("eth0; flush ruleset", "-eth0", "x" * 16, "", 'eth0"'):
            try:
                validate_iface(bad)
            except InputError:
                continue
            raise SelfTestError(f"unsafe interface name accepted: {bad!r}")
        try:
            build_leak_guard_plan(lan="eth1", tunnel="eth1")
        except InputError:
            pass
        else:
            raise SelfTestError("LAN == tunnel accepted")
        try:
            parse_nft_ruleset("table inet x {\n chain y {\n")
        except InputError:
            return "injection, duplicates, unbalanced braces refused"
        raise SelfTestError("unbalanced ruleset accepted")

    def c_cgroup() -> str:
        for pct in range(1, 51):
            spec = build_cgroup_v2_governor(pct)
            expect(spec.cpu_quota_us == pct * 1000, f"cpu.max rounding error at {pct}%: {spec.cpu_quota_us}")
        spec = build_cgroup_v2_governor(10)
        expect(spec.cpu_max_line == "10000 100000" and spec.swap_max_bytes == 0, "10% profile wrong")
        return 'cpu.max="10000 100000", exact for 1..50%'

    def c_cgroup_audit() -> str:
        import tempfile
        spec = build_cgroup_v2_governor(10)
        with tempfile.TemporaryDirectory() as tmp:
            for fname, val in (("cpu.max", "10000 100000"), ("memory.high", str(spec.memory_high_bytes)),
                               ("memory.swap.max", "0")):
                Path(tmp, fname).write_text(val + "\n", encoding="utf-8")
            good = audit_cgroup_dir(tmp, spec)
            Path(tmp, "cpu.max").write_text("max 100000\n", encoding="utf-8")
            bad = audit_cgroup_dir(tmp, spec)
        expect(good.passed and not bad.passed, "cgroup audit controls misbehaved")
        return "quota honoured / 'max' drift rejected"

    def c_chain() -> str:
        a = audit_leak_guard(parse_nft_ruleset(lg["nftables"]), "eth1", "eth0", "wg0")
        rep = seal_report([{"kind": "plan", **lg}, {"kind": "audit", **asdict(a)}], "PASS", {"violations": []})
        expect(not verify_report_dict(json.loads(json.dumps(rep))), "fresh report failed verification")
        bad = json.loads(json.dumps(rep))
        bad["chain"][1]["payload"]["nftables"] = bad["chain"][1]["payload"]["nftables"].replace("policy drop", "policy accept")
        expect(bool(verify_report_dict(bad)), "ruleset tampering inside report not detected")
        return "intact chain verified, tampered ruleset caught"

    return run_controls([
        ("l2-passive plan passes host-silence audit", c_l2),
        ("tampered l2 ruleset rejected", c_l2_bad),
        ("leak-guard plans pass fail-closed audit", c_lg),
        ("`nft list ruleset` dump format parsed", c_list_style),
        ("tampered leak-guard rulesets rejected", c_tampered),
        ("unsafe interface names / bad rulesets refused", c_inputs),
        ("cgroup v2 cpu.max integer math", c_cgroup),
        ("cgroup v2 directory audit (pass + drift)", c_cgroup_audit),
        ("SHA-256 report chain verify + tamper detection", c_chain),
    ])


EPILOG = """\
examples:
  # built-in calibration (positive + negative controls), < 2 s
  python3 scripts/f1_net_guard_bridge.py --self-test

  # Ghost inline tap plan (eth0 <-> eth1, zero host emissions); nothing is applied
  python3 scripts/f1_net_guard_bridge.py --profile l2-passive --show-nft

  # fail-closed gateway: laptop on eth1 may only leave through wg0
  python3 scripts/f1_net_guard_bridge.py --profile leak-guard --tunnel-iface wg0 \\
      --emit-script f1_leak_guard.sh --out leak_guard_plan.json

  # audit the live ruleset offline (export first: nft list ruleset > ruleset.txt)
  python3 scripts/f1_net_guard_bridge.py --profile leak-guard --audit-ruleset ruleset.txt

  # demos without hardware
  python3 scripts/f1_net_guard_bridge.py --demo tampered-gateway

exit codes: 0 = pass, 1 = audit failure, 2 = CLI or input error
"""


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="f1_net_guard_bridge.py",
        description="Flipper One dual-Ethernet profiles (l2-passive tap, leak-guard gateway), offline nftables "
                    "auditor and cgroups v2 quota builder. Never modifies kernel state.",
        epilog=EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--self-test", action="store_true", help="run built-in calibration controls and exit")
    mode.add_argument("--demo", choices=["ghost-tap", "field-gateway", "tampered-gateway"],
                      help="run a realistic scenario without hardware")
    mode.add_argument("--write-demo-fixtures", metavar="DIR",
                      help="write sample `nft list ruleset` dumps and cgroup dirs to DIR")
    mode.add_argument("--verify-report", metavar="FILE", help="verify the SHA-256 hash chain of a report and exit")
    mode.add_argument("--audit-ruleset", metavar="FILE", help="statically audit an `nft list ruleset` dump for --profile")
    mode.add_argument("--audit-cgroup", metavar="DIR", help="audit cpu.max / memory.high / memory.swap.max in a cgroup dir")
    ap.add_argument("--profile", choices=["l2-passive", "leak-guard"], default="l2-passive",
                    help="profile to render or audit (default: l2-passive)")
    ap.add_argument("--eth-a", default="eth0", help="l2-passive: first tap port (default: eth0)")
    ap.add_argument("--eth-b", default="eth1", help="l2-passive: second tap port (default: eth1)")
    ap.add_argument("--bridge", default="br_diag0", help="l2-passive: bridge name (default: br_diag0)")
    ap.add_argument("--no-forward-link-local", action="store_true",
                    help="l2-passive: do not forward 802.1X EAPOL / LLDP between the ports")
    ap.add_argument("--lan-iface", default="eth1", help="leak-guard: client-facing port (default: eth1)")
    ap.add_argument("--wan-iface", default="eth0", help="leak-guard: uplink carrying the tunnel underlay (default: eth0)")
    ap.add_argument("--tunnel-iface", default="wg0", help="leak-guard: the only allowed egress (default: wg0)")
    ap.add_argument("--underlay-endpoint", metavar="IPV4:PORT",
                    help="leak-guard: pin the underlay to one endpoint instead of a WireGuard fwmark")
    ap.add_argument("--underlay-proto", default="udp", choices=["udp", "tcp"], help="underlay protocol (default: udp)")
    ap.add_argument("--underlay-fwmark", default=hex(WG_DEFAULT_FWMARK),
                    help=f"leak-guard: fwmark set on the WireGuard underlay (default: {hex(WG_DEFAULT_FWMARK)})")
    ap.add_argument("--cpu-quota-pct", type=int, default=10,
                    help="cgroups v2 CPU cap for helpers, percent of one core, 1..50 (default: 10)")
    ap.add_argument("--memory-high-mb", type=int, default=256, help="cgroups v2 memory.high in MiB (default: 256)")
    ap.add_argument("--dry-run", action="store_true",
                    help="accepted for compatibility; dry-run is always on (this tool never applies changes)")
    ap.add_argument("--emit-script", metavar="FILE", help="write the plan as a reviewable POSIX shell script")
    ap.add_argument("--show-nft", action="store_true", help="print the rendered nftables ruleset")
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
        if args.demo:
            return cmd_demo(args)
        if args.audit_ruleset:
            return cmd_audit_ruleset(args)
        if args.audit_cgroup:
            return cmd_audit_cgroup(args)
        return cmd_plan(args)
    except (InputError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())

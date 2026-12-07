# Dual-Ethernet Profiles: Ghost L2 Tap, Fail-Closed Leak-Guard & cgroups v2 Quotas

**Tool:** [`scripts/f1_net_guard_bridge.py`](../scripts/f1_net_guard_bridge.py) · **Target:** RK3576 `eth0` / `eth1` (RTL8211F-CG PHYs), Linux nftables + cgroups v2 · **Sub-projects:** Linux, Testing

Flipper One is one of very few pocket devices with **two independent Gigabit Ethernet ports** on a full Linux SoC. That makes it a natural inline instrument. This tool turns two common field configurations into declarative, auditable plans:

| Profile | One-line purpose |
| :--- | :--- |
| `l2-passive` ("Ghost inline tap") | Sit transparently between a device and its switch and emit **nothing** of your own: no MAC-sourced frames, no ARP, no NDP/MLD, no STP BPDUs. |
| `leak-guard` ("Fail-closed field gateway") | Let a laptop on `eth1` reach the world **only** through `wg0` / `tun0`. If the tunnel drops, traffic stops instead of leaking in clear text. |

**Safety model:** the tool never touches kernel state. It renders a plan (dry-run is the only mode), optionally writes it as a reviewable shell script (`--emit-script`), and statically audits rulesets exported with `nft list ruleset` and existing cgroup directories. JSON reports include the evidence scope and a SHA-256 hash chain. A static ruleset result covers the checks listed below. Confirm actual wire behavior with an independent capture on an isolated test bench.

---

## 1. Why This Matters on Flipper One

| Flipper One trait | Design decision |
| :--- | :--- |
| Two RJ45 ports on separate PHYs | `eth0 ↔ eth1` software bridge for inline taps; `eth1` (client) / `eth0` (uplink) split for the gateway. |
| Full Linux network stack | Stock behaviour (DAD, Router Solicitations, MLD reports, ARP probes, LLDP daemons) would betray an inline device within seconds; the plan disables each source *and* adds an nftables host-silence backstop. |
| Inline between real equipment (PoE cameras, PLCs, VoIP phones) | 802.1X EAPOL and LLDP from the downstream device are forwarded (`group_fwd_mask 0x4008`) so port-based NAC and LLDP-MED voice VLAN assignment keep working through the tap. |
| Battery budget (TI BQ28Z620 fuel gauge) and thermals | Helper scripts (capture rotation, flow export, triage) run in a cgroups v2 group with a hard CPU quota and no swap. `cpu.max = "10000 100000"` is **10% of one core**, i.e. 1.25% of the 8-core RK3576. |
| eMMC/SD storage | `memory.swap.max = 0`: background helpers never swap, avoiding flash wear and latency spikes on the forwarding path. |

---

## 2. Architecture

### `l2-passive`

```text
  PoE injector / camera / PLC / phone                  managed switch
           │                                                 │
       ┌───┴──────────── Flipper One ────────────────────────┴───┐
       │  eth0 ───────────┐               ┌─────────────── eth1   │
       │   (no IP,        │   br_diag0    │       (no IP,          │
       │    arp off,      └──► bridge ◄───┘        arp off)        │
       │    IPv6 off)        stp off, mcast_snooping 0,           │
       │                     group_fwd_mask 0x4008 (EAPOL+LLDP)   │
       │                                                           │
       │  nftables host-silence (applied BEFORE links come up):   │
       │    bridge output  oifname {eth0,eth1}          drop       │
       │    arp    output  oifname {br_diag0,eth0,eth1} drop       │
       │    inet   output  oifname {br_diag0,eth0,eth1} drop       │
       │  forward path untouched → transparent                    │
       └───────────────────────────────────────────────────────────┘
```

Ordering matters: the silence ruleset is loaded first, `net.ipv6.conf.default.disable_ipv6=1` is set before the bridge exists (so the bridge is born without IPv6 and never runs DAD), and links come up last. `AF_PACKET` sockets bypass nftables output hooks, so the plan's preflight lists `ss -0 -p` to prove no LLDP/DHCP/mDNS daemon holds a packet socket on the tap ports.

### `leak-guard`

```text
  audit laptop ──── eth1 [ Flipper One ] eth0 ──── hostile uplink ──── Internet
                     │                       ▲
                     │  forward: only        │ output: only the underlay,
                     └──► eth1 → wg0 ──► wg0 ┘ pinned by fwmark 0xca6c
                                              (or one IPv4:PORT endpoint)
  nftables (one atomic `nft -f` transaction, table inet f1_leak_guard):
    input   policy drop  (lo, established, DNS 53 + DHCP 67 from eth1)
    forward policy drop  (IPv6 drop, MSS clamp, eth1→wg0, wg0→eth1 established)
    output  policy drop  (lo, established, wg0, pinned underlay, DHCP replies to eth1)
    nat     masquerade only on wg0
  sysctl net.ipv4.ip_forward=1 is the LAST step; teardown disables it FIRST.
```

### Acceptance criteria (static audit)

The auditor parses the multi-line format printed by `nft list ruleset` (named priorities, counters, sets) as well as the tool's own output. A hook is considered fail-closed when at least one `inet` filter chain on that hook has `policy drop` and every `accept` in it is on the allow-list below; the result describes the static checks on that chain. Base-chain interaction, packet state and runtime configuration require separate verification.

| Check | Basis | Pass criterion |
| :--- | :--- | :--- |
| `l2.host_frames_silenced` | nftables `bridge` family, output hook | drop for frames leaving via `eth0` and `eth1` |
| `l2.host_arp_silenced` | nftables `arp` family, output hook | drop on `br_diag0` (or both ports) |
| `l2.host_ip_silenced` | nftables `inet` family, output hook | drop on `br_diag0` for IPv4 and IPv6 |
| `l2.forwarding_transparent` | tap must not black-hole traffic | no `bridge` forward chain with `policy drop` or unconditional drop |
| `leak.input_fail_closed` | atomic nftables, default deny | `policy drop`, no `jump`/`goto` (not statically auditable) |
| `leak.forward_fail_closed` | default deny | accepts limited to LAN → tunnel and established or related replies from tunnel → LAN, with an unconditional IPv6 drop before accepts |
| `leak.output_fail_closed` | default deny | accepts limited to `lo`, TUN, established, WAN **with** `meta mark` or a single `ip daddr` host, DHCP replies (`udp sport 67`) to LAN |
| `leak.lan_to_tunnel_path` | client has exactly one exit | `iifname LAN oifname TUN accept` present |
| `leak.ipv6_forward_blocked` | no IPv6 bypass around an IPv4 tunnel | explicit `meta nfproto ipv6 … drop` on forward |
| `leak.nat_tunnel_only` | no clear-text NAT path | every `masquerade`/`snat` restricted to `oifname TUN` |
| `cgroup.cpu_max` | Linux cgroups v2 `cpu.max` | quota/period ratio `≤ 10000/100000` (for `--cpu-quota-pct 10`) |
| `cgroup.memory_swap_max` | cgroups v2 | `memory.swap.max == 0` |
| `cgroup.memory_high` | cgroups v2 | `memory.high ≤` configured limit (default 256 MiB) |

Interface names are validated against `^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$` (Linux `IFNAMSIZ`), so nothing that reaches the rendered shell script or ruleset can carry shell or nft metacharacters. LAN, WAN and tunnel must be distinct.

Exit codes: `0` audit passes · `1` audit violation · `2` CLI/input error.

---

## 3. Field Playbooks

Generate offline fixtures (exported rulesets and cgroup directories) once:

```bash
python3 scripts/f1_net_guard_bridge.py --write-demo-fixtures f1_fixtures
```

```text
[OK] f1_net_guard_bridge fixtures written to f1_fixtures/
     nft_leak_guard_ok.txt
     nft_leak_guard_tampered.txt
     nft_l2_passive_ok.txt
     cgroup_ok/
     cgroup_drifted/
```

### Playbook A — "Ghost Inline Ethernet Tap" (`l2-passive`)

**Situation.** You need to observe what an IP camera, an industrial PLC or a VoIP phone says to its managed switch — firmware update checks, cleartext Modbus/TCP, SIP registration — without being visible yourself. The switch port runs 802.1X and the phone gets its voice VLAN through LLDP-MED, so the tap must forward those link-local frames, and it must never source a frame with its own MAC (a new MAC on the port can trip port-security or show up in the NAC).

```text
   ┌──────────────┐  PoE   ┌──────────────┐        ┌───────────────────────────┐        ┌──────────────────┐
   │ IP camera /  │◄──────►│ PoE injector │◄──────►│ eth0  Flipper One  eth1   │◄──────►│ managed switch   │
   │ PLC / phone  │        └──────────────┘        │      br_diag0 (no IP)     │        │ 802.1X, LLDP-MED │
   └──────────────┘                                │  tcpdump -i br_diag0 ...  │        └──────────────────┘
                                                   └───────────────────────────┘
          EAPOL + LLDP forwarded (group_fwd_mask 0x4008); host TX counters stay at 0
```

Render and audit the plan (nothing is applied):

```bash
python3 scripts/f1_net_guard_bridge.py --profile l2-passive --show-nft
```

```text
== Flipper One :: f1_net_guard_bridge 2.0.1 :: l2-passive plan + static audit
  [PASS] l2.host_frames_silenced    bridge output drop         bridge-family output drops on eth0,eth1
  [PASS] l2.host_arp_silenced       arp output drop            arp-family output drops on br_diag0
  [PASS] l2.host_ip_silenced        inet output drop           inet output drops on br_diag0 (IPv4+IPv6)
  [PASS] l2.forwarding_transparent  no forward drops           bridge forward path untouched
  VERDICT: PASS | chain head 8538911df8b09f75

  Plan (l2-passive, dry-run: nothing was applied). Apply order:
    1. nft -f f1_l2_passive.nft                                  # silence first: nothing can leak during bring-up
    2. sysctl -q -w net.ipv6.conf.default.disable_ipv6=1         # bridge is born without IPv6 (no DAD/RS/MLD)
    3. sysctl -q -w net.ipv6.conf.eth0.disable_ipv6=1
    4. sysctl -q -w net.ipv6.conf.eth1.disable_ipv6=1
    5. sysctl -q -e -w net.bridge.bridge-nf-call-iptables=0      # bridged frames bypass L3 hooks (if br_netfilter loaded)
    ...
   12. ip link add name br_diag0 type bridge stp_state 0 forward_delay 0 mcast_snooping 0 group_fwd_mask 0x4008
   13. ip link set dev eth0 master br_diag0 arp off multicast off
   14. ip link set dev eth1 master br_diag0 arp off multicast off
   15. ip link set dev br_diag0 arp off multicast off up
   16. ip link set dev eth0 up
   17. ip link set dev eth1 up
  Preflight / verification:
     - ss -0 -p                                                  # AF_PACKET users (lldpd, dhclient, avahi) bypass nftables output hooks
     - ip -br addr show dev eth0; ip -br addr show dev eth1       # expect no addresses
     - nft list table bridge f1_l2_silent                        # counters must stay at 0 while tapping
  ...

# Flipper One l2-passive host-silence ruleset (atomic: apply with nft -f)
table bridge f1_l2_silent
delete table bridge f1_l2_silent
table bridge f1_l2_silent {
    chain output {
        type filter hook output priority 0; policy accept;
        oifname { "eth0", "eth1" } counter drop
    }
    chain forward {
        type filter hook forward priority 0; policy accept;
    }
}
...
```

The `table … / delete table … / table … { }` idiom makes the load idempotent and atomic inside one `nft -f` transaction, without flushing tables that belong to other services.

Write the plan as a script, review it, run it on the device, then capture:

```bash
python3 scripts/f1_net_guard_bridge.py --profile l2-passive --emit-script f1_l2_passive.sh --out reports/l2_plan.json
```

```bash
# on the device (root), after reviewing the script
sh f1_l2_passive.sh
tcpdump -i br_diag0 -w capture.pcap 'not ether proto 0x888e'   # everything except EAPOL
nft list ruleset > ruleset.txt                                   # export for the offline audit below
```

Audit the exported ruleset on any machine. A good export passes; a ruleset where someone removed the bridge output drop "to get DHCP working" fails:

```bash
python3 scripts/f1_net_guard_bridge.py --profile l2-passive --audit-ruleset f1_fixtures/nft_l2_passive_ok.txt
```

```text
== Flipper One :: f1_net_guard_bridge 2.0.1 :: offline l2-passive ruleset audit
  [PASS] l2.host_frames_silenced    bridge output drop         bridge-family output drops on eth0,eth1
  [PASS] l2.host_arp_silenced       arp output drop            arp-family output drops on br_diag0
  [PASS] l2.host_ip_silenced        inet output drop           inet output drops on br_diag0 (IPv4+IPv6)
  [PASS] l2.forwarding_transparent  no forward drops           bridge forward path untouched
  VERDICT: PASS | chain head 87ef970baa5890bb
```

Pass `--no-forward-link-local` when the switch port must *not* see the downstream device's LLDP/EAPOL (for example when you intend to authenticate the port yourself later).

### Playbook B — "Fail-Closed Field Gateway" (`leak-guard`)

**Situation.** You are on a hostile network (conference Wi-Fi bridged to Ethernet, a client's guest VLAN) and want your audit laptop online only through your WireGuard tunnel. Desktop VPN clients leak during reconnects, before login, and through IPv6. Flipper One sits between the laptop and the uplink and enforces the policy in the kernel, independent of anything the laptop does. Background helpers on Flipper One are capped at 10% of one core with no swap, to protect battery and forwarding latency.

```text
 ┌───────────────┐      ┌──────────────────────── Flipper One ─────────────────────────┐      ┌──────────────┐
 │ audit laptop  │      │ eth1 ──► [forward: eth1→wg0 only] ──► wg0 ══ WireGuard ══╗    │      │ hostile LAN  │
 │ DHCP from F1  │◄────►│  DNS/DHCP served locally            (fwmark 0xca6c)     ║    │◄────►│ / uplink     │
 │ (no other way │ eth1 │                                     eth0 ◄══════════════╝    │ eth0 │              │
 │  out)         │      │ tunnel down ⇒ forward policy drop ⇒ nothing leaves in clear  │      └──────────────┘
 └───────────────┘      │ helpers: cgroup f1_bg_telemetry cpu.max "10000 100000"       │
                        └──────────────────────────────────────────────────────────────┘
```

```bash
python3 scripts/f1_net_guard_bridge.py --profile leak-guard --tunnel-iface wg0 --cpu-quota-pct 10 --emit-script f1_leak_guard.sh --out reports/leak_guard_plan.json
```

```text
[OK] reviewable script written to f1_leak_guard.sh (not executed)
== Flipper One :: f1_net_guard_bridge 2.0.1 :: leak-guard plan + static audit
  [PASS] leak.input_fail_closed     policy drop                inet input: policy drop, auditable
  [PASS] leak.forward_fail_closed   policy drop                only eth1->wg0 (+ established)
  [PASS] leak.output_fail_closed    policy drop                lo, tunnel, pinned underlay, DHCP replies
  [PASS] leak.lan_to_tunnel_path    eth1->wg0                  client traffic has exactly one exit
  [PASS] leak.ipv6_forward_blocked  explicit drop              no IPv6 bypass around an IPv4 tunnel
  [PASS] leak.nat_tunnel_only       0 bad rule(s)              masquerade only on wg0
  VERDICT: PASS | chain head 84bba6c93793de38 | report -> reports/leak_guard_plan.json

  Plan (leak-guard, dry-run: nothing was applied). Apply order:
    1. nft -f f1_leak_guard.nft                                  # fail-closed BEFORE forwarding is enabled
    2. sysctl -q -w net.ipv6.conf.eth1.disable_ipv6=1
    3. sysctl -q -w net.ipv6.conf.all.forwarding=0
    4. wg set wg0 fwmark 0xca6c                                   # mark the WireGuard underlay
    5. sysctl -q -w net.ipv4.ip_forward=1                        # last step
  Preflight / verification:
     - wg show wg0
     - nft list table inet f1_leak_guard
  cgroups v2: cpu.max="10000 100000" memory.high=268435456 memory.swap.max=0  (10% of one core = 1.25% of the 8-core RK3576)
     systemd: systemd-run --scope --slice=f1_bg_telemetry.slice -p CPUQuota=10% -p MemoryHigh=256M -p MemorySwapMax=0 -- <helper command>
  (add --show-nft to print the ruleset, --emit-script FILE to write a reviewable script)
```

Why each piece exists:

* **Pinned underlay.** With `output policy drop` and only `oifname "wg0" accept`, WireGuard's own encrypted UDP on `eth0` would be dropped and the tunnel could never come up. The plan allows exactly the underlay: packets carrying WireGuard's fwmark, or, with `--underlay-endpoint 203.0.113.10:51820`, one literal IPv4 endpoint (no DNS lookups in the clear). OpenVPN-style `tun0` works the same way: `--tunnel-iface tun0 --underlay-endpoint 203.0.113.10:1194 --underlay-proto tcp`.
* **Tunnel-only masquerade.** The laptop's private address is translated only on `wg0`; there is no NAT path to `eth0`.
* **IPv6 forward drop and MSS clamp.** No IPv6 bypass of an IPv4-only tunnel; TCP MSS follows the tunnel MTU so large transfers do not stall.

**Catching drift.** During a long engagement someone adds two "temporary" rules to debug a captive portal. Export with `nft list ruleset > ruleset.txt` and audit offline:

```bash
python3 scripts/f1_net_guard_bridge.py --profile leak-guard --audit-ruleset f1_fixtures/nft_leak_guard_tampered.txt
```

```text
== Flipper One :: f1_net_guard_bridge 2.0.1 :: offline leak-guard ruleset audit
  [PASS] leak.input_fail_closed     policy drop                inet input: policy drop, auditable
  [FAIL] leak.forward_fail_closed   violated                   only eth1->wg0 (+ established)
  [FAIL] leak.output_fail_closed    violated                   lo, tunnel, pinned underlay, DHCP replies
  [PASS] leak.lan_to_tunnel_path    eth1->wg0                  client traffic has exactly one exit
  [PASS] leak.ipv6_forward_blocked  explicit drop              no IPv6 bypass around an IPv4 tunnel
  [PASS] leak.nat_tunnel_only       0 bad rule(s)              masquerade only on wg0
  VERDICT: FAIL | chain head 917008083d18be8d
  ! inet f1_leak_guard/forward: 'iifname "eth1" oifname "eth0" accept' permits forwarding outside eth1->wg0
  ! inet f1_leak_guard/output: 'oifname "eth0" accept' permits un-tunnelled host egress
```

**Auditing the helper quota.** Point the auditor at the live cgroup directory (read-only), or at the fixtures:

```bash
python3 scripts/f1_net_guard_bridge.py --audit-cgroup f1_fixtures/cgroup_drifted
```

```text
== Flipper One :: f1_net_guard_bridge 2.0.1 :: cgroup v2 quota audit
  [FAIL] cgroup.cpu_max          'max 100000'               <= 10000 100000
  [FAIL] cgroup.memory_swap_max  'max'                      == '0'
  [PASS] cgroup.memory_high      '268435456'                <= 268435456
  VERDICT: FAIL | chain head 3d888d5aaee74103
  ! cpu.max is 'max 100000'; expected a ratio <= 10000 100000
  ! memory.swap.max is 'max'; expected '0' (flash wear, latency jitter)
```

```bash
# on the device
python3 scripts/f1_net_guard_bridge.py --audit-cgroup /sys/fs/cgroup/f1_bg_telemetry
```

---

## 4. Calibration (`--self-test`)

| Control | Expected |
| :--- | :--- |
| `l2-passive` plan vs. its own auditor | PASS; `group_fwd_mask 0x4008` present; silence ruleset is step 1 |
| `l2-passive` with bridge drop removed and forward `policy drop` | ≥ 2 violations |
| `leak-guard` variants (fwmark, WireGuard endpoint, `tun0`/TCP endpoint) | PASS |
| `nft list ruleset`-style dump (named priorities, counters) | parsed and PASS |
| Tampered `leak-guard` (WAN accepts, forward policy flip, IPv6 drop removed) | each detected |
| Unsafe names (`eth0; flush ruleset`, `-eth0`, 16 chars, quotes), LAN = tunnel, unbalanced braces | refused |
| `cpu.max` for every percentage 1..50 | exact integer quota (a float implementation yields `28999` for 29%) |
| cgroup directory audit | quota honoured; `max` drift rejected |
| Report chain | verifies; a ruleset edited inside the sealed report is detected |

```bash
python3 scripts/f1_net_guard_bridge.py --self-test
```

---

## 5. CLI Reference

```text
--self-test | --demo {ghost-tap,field-gateway,tampered-gateway} | --write-demo-fixtures DIR
  | --verify-report FILE | --audit-ruleset FILE | --audit-cgroup DIR
--profile {l2-passive,leak-guard}       (default: l2-passive)
--eth-a / --eth-b / --bridge            l2-passive ports and bridge (eth0, eth1, br_diag0)
--no-forward-link-local                 do not forward EAPOL / LLDP through the tap
--lan-iface / --wan-iface / --tunnel-iface   leak-guard roles (eth1, eth0, wg0)
--underlay-endpoint IPV4:PORT           pin the underlay to one endpoint instead of a fwmark
--underlay-proto {udp,tcp}              (default: udp)
--underlay-fwmark N                     (default: 0xca6c)
--cpu-quota-pct N                       1..50 percent of one core (default: 10)
--memory-high-mb N                      16..4096 (default: 256)
--emit-script FILE                      write a reviewable POSIX sh script (never executed)
--show-nft                              print the rendered ruleset
--dry-run                               accepted for compatibility; always on
--out FILE / --json                     sealed report to file / stdout
```

# Subsystem Validation Harness: Network Isolation & Hardware TRNG Health

**Tool:** [`scripts/f1_subsys_validate.py`](../scripts/f1_subsys_validate.py) · **Target:** Flipper One Linux userspace (RK3576, Debian ARM64) · **Sub-projects:** Testing, Linux

A zero-dependency harness for two diagnostic checks:

1. **Network profile** — compare default routes, IPv6 addresses, resolvers and listeners against the expected host profile. Packet capture on a test bench measures actual emissions.
2. **Hardware RNG sample** — screen a fresh `/dev/hwrng` sample for statistical anomalies using checks inspired by NIST SP 800-90B. The result supports regression tracking.

Every run is sealed into a SHA-256 hash-chained JSON report and can be appended to a SQLite log for hardware-in-the-loop (HIL) regression tracking.

---

## 1. Why This Matters on Flipper One

| Flipper One trait | Consequence | What the harness checks |
| :--- | :--- | :--- |
| Two RJ45 ports (`eth0`, `eth1`, RTL8211F-CG PHYs) on a full Linux stack | The moment a cable is inserted, stock services (DHCP client, SLAAC, mDNS, LLMNR) announce the device before the operator has typed a command | IPv4/IPv6 default routes, global IPv6 addresses, MAC-derived EUI-64 IIDs, non-loopback resolvers, mDNS/LLMNR/NetBIOS/SSDP/WS-Discovery listeners, exposed TCP listeners |
| Pocket device that generates WireGuard / SSH keys in the field | Regression screening can flag changes in the RNG sample distribution | MCV min-entropy, Repetition Count Test, Adaptive Proportion Test, Shannon entropy, monobit, longest run |
| RK3576 SoC TRNG exposed through the kernel `hw_random` framework as `/dev/hwrng` (when the driver is enabled) | Ring-oscillator sources drift with temperature, supply voltage and silicon lot; cold boot is the worst case | Raw-sample health on every cold boot, regression-logged per board |
| Minimal Debian ARM64 rootfs, battery-powered | No room for `rngtest`, `dieharder` or Python wheels | Python 3 standard library only; a 64 KiB sample evaluates in well under a second |

The tool **never writes** to `/proc`, `/sys` or the network. It can analyse live host state or a saved snapshot, and writes reports and SQLite logs only when requested.

---

## 2. Architecture

```text
            ┌──────────────────────────── f1_subsys_validate.py ────────────────────────────┐
 /proc/net/route ──┐                                                                       │
 /proc/net/ipv6_route ─┤  parse (little-endian IPv4, RTF_UP / RTF_REJECT flags,             │
 /proc/net/if_inet6 ───┤  scope 0x00 = global, ff:fe = EUI-64, tcp6 word order)            │
 /proc/net/{tcp,udp}{,6}┤──► net checks ──┐                                                │
 /etc/resolv.conf ─────┘                  │                                                │
   (or --net-snapshot DIR)                ├──► Check[] ──► seal_report() ──► JSON (--out)  │
                                          │       │          SHA-256 chain      SQLite (--sqlite)
 /dev/hwrng ──► exact-length read ──► rng checks ─┘          meta → records → summary      │
   (or a captured dump)   (loops over short reads,                                         │
                           EOF / timeout → exit 2)                                         │
            └──────────────────────────────────────────────────────────────────────────────┘
```

* **Fail-closed:** with `--expect-isolated`, all seven `/proc/net` files and `resolv.conf` are required for a passing verdict. In inventory mode, missing sources are listed and unavailable checks are marked `SKIP`. Malformed snapshot records return exit code `2` in either mode.
* **Exact-length RNG reads:** `/dev/hwrng` may return fewer bytes than requested. The reader loops until the sample is complete, and aborts with exit code `2` on EOF or after `--read-timeout`. It never silently substitutes `/dev/urandom` for a missing hardware source.
* **Snapshots:** `--net-snapshot DIR` evaluates copies of the same files, so a field operator can capture a device state and audit it on another machine.

### Acceptance criteria

| Check | Standard / rationale | Pass criterion |
| :--- | :--- | :--- |
| `rng.min_entropy_mcv` | NIST SP 800-90B §6.3.1 most-common-value estimate, 99% upper bound on p_max | `H_min ≥ 6.50` bits/byte |
| `rng.repetition_count` | NIST SP 800-90B §4.4.1, α = 2⁻²⁰, H = 6.5 → `C = 1 + ⌈20/H⌉ = 5` | longest run of identical bytes `< 5` |
| `rng.adaptive_proportion` | NIST SP 800-90B §4.4.2, W = 512, `C = 1 + CRITBINOM(512, 2⁻⁶·⁵, 1−2⁻²⁰) = 21` | max occurrences of a window's first byte `< 21` |
| `rng.shannon_entropy` | Plug-in estimate (sanity bound) | `≥ 7.80` bits/byte |
| `rng.monobit_balance` | Binomial z-score of the ones count (FIPS 140-3 era power-up style check, scaled to sample size) | `\|z\| ≤ 4.5` |
| `rng.longest_bit_run` | Longest run of identical bits | `≤ ⌈log₂ n_bits⌉ + 14` |
| Sample size | MCV bound is too loose below 8 KiB for a 6.5 bits/byte claim | `8192 ≤ --sample-bytes ≤ 1 MiB` (default 16384) |
| `net.default_route_v4` / `_v6` | Embedded isolation profile | `0` default routes (lo `RTF_REJECT` entries ignored) |
| `net.global_ipv6_addrs` | SLAAC with EUI-64 leaks the MAC beyond L2 | `0` global-scope addresses |
| `net.dns_loopback_only` | Resolver hygiene: queries must hit a local stub first | every `nameserver` on `127.0.0.0/8` or `::1` |
| `net.chatty_udp_listeners` | Host-announcing protocols | no non-loopback UDP 137, 138, 1900, 3702, 5353, 5355 |
| `net.exposed_tcp_listeners` | Attack surface review | reported as `WARN` (not a failure) |

Exit codes: `0` all checks pass · `1` at least one `FAIL` · `2` CLI/input error (bad flag, malformed snapshot, missing RNG source, short read, undersized sample).

---

## 3. Field Playbooks

All commands run from the repository root. To try them without hardware, first generate the fixtures:

```bash
python3 scripts/f1_subsys_validate.py --write-demo-fixtures f1_fixtures
```

```text
[OK] f1_subsys_validate fixtures written to f1_fixtures/
     net_isolated/  (route, ipv6_route, if_inet6, tcp, tcp6, udp, udp6, resolv.conf)
     net_untrusted_lan/  (route, ipv6_route, if_inet6, tcp, tcp6, udp, udp6, resolv.conf)
     trng_healthy.bin  (65536 bytes)
     trng_stuck_bit.bin  (65536 bytes)
```

### Playbook A — Pre-engagement OS profile leak check

**Situation.** You are about to plug Flipper One into a client's office LAN (or a hotel network) to start an assessment. Use the snapshot to flag existing configuration and listeners. Verify post-link behavior with an independent packet capture on an isolated test network.

```text
   Flipper One (cable NOT yet connected)                untrusted LAN
  ┌────────────────────────────────────┐               ┌──────────────────────┐
  │ f1_subsys_validate --check net     │   eth0  ╳     │ DHCP server, RA      │
  │   --expect-isolated                │ ─────────────►│ router, SIEM sensor, │
  │ reads /proc/net/*, resolv.conf     │               │ LLMNR/mDNS listeners │
  └────────────────────────────────────┘               └──────────────────────┘
          PASS  → connect the cable
          FAIL  → fix the listed leak classes first (exit code 1)
```

**On the device**, gate the link on the check:

```bash
# on the device
python3 scripts/f1_subsys_validate.py --check net --expect-isolated --out reports/preflight.json \
  && ip link set eth0 up
```

**Capture-and-audit variant** (useful when the device image is under review and you want the audit on a workstation):

```bash
# on the device: copy the inputs, nothing else
mkdir -p snap && cp /proc/net/route /proc/net/ipv6_route /proc/net/if_inet6 \
  /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6 /etc/resolv.conf snap/
```

**Dry run on any machine** — the stock image that let DHCP and SLAAC run as soon as the link came up:

```bash
python3 scripts/f1_subsys_validate.py --check net --expect-isolated --net-snapshot f1_fixtures/net_untrusted_lan
```

```text
== Flipper One :: f1_subsys_validate 2.0.1 :: network isolation
  [FAIL] net.default_route_v4       1 route(s)                 == 0 when isolated (via 192.168.1.1 on eth0)
  [FAIL] net.default_route_v6       1 route(s)                 == 0 when isolated
  [FAIL] net.global_ipv6_addrs      1 addr (1 EUI-64)          == 0 when isolated (SLAAC EUI-64 leaks the MAC)
  [FAIL] net.dns_loopback_only      0/2 loopback               all nameservers on 127.0.0.0/8 or ::1
  [FAIL] net.chatty_udp_listeners   mDNS:5353,LLMNR:5355       no mDNS/LLMNR/NetBIOS/SSDP/WSD responders
  [WARN] net.exposed_tcp_listeners  22                         review: services reachable from the LAN
  VERDICT: FAIL | chain head ef8a261899b76ef1
```

Each `FAIL` maps to a concrete fix: disable the DHCP client and `accept_ra` on the engagement port, set `addr_gen_mode` to `stable_privacy` or disable IPv6, point `resolv.conf` at a local stub, and stop `avahi-daemon` / LLMNR in `systemd-resolved`. After hardening:

```bash
python3 scripts/f1_subsys_validate.py --check net --expect-isolated --net-snapshot f1_fixtures/net_isolated --out reports/preflight.json
```

```text
== Flipper One :: f1_subsys_validate 2.0.1 :: network isolation
  [PASS] net.default_route_v4       0 route(s)                 == 0 when isolated
  [PASS] net.default_route_v6       0 route(s)                 == 0 when isolated
  [PASS] net.global_ipv6_addrs      0 addr (0 EUI-64)          == 0 when isolated
  [PASS] net.dns_loopback_only      1/1 loopback               all nameservers on 127.0.0.0/8 or ::1
  [PASS] net.chatty_udp_listeners   none                       no mDNS/LLMNR/NetBIOS/SSDP/WSD responders
  [PASS] net.exposed_tcp_listeners  none                       review: services reachable from the LAN
  VERDICT: PASS | chain head b721602993812fb5 | report -> reports/preflight.json
```

The sealed `reports/preflight.json` is evidence that the device was quiet at connection time; attach it to the engagement log. The JSON keeps the decoded detail, for example:

```json
{
  "kind": "net_isolation",
  "default_routes_v4": [{"iface": "eth0", "gateway": "192.168.1.1"}],
  "global_ipv6_addrs": [{"iface": "eth0", "address": "2001:db8:12:34:211:22ff:fe33:4455",
                         "ula": false, "eui64_mac_derived": true}],
  "non_loopback_nameservers": ["192.168.1.1", "8.8.8.8"],
  "chatty_udp_listeners": [{"proto": "udp", "address": "0.0.0.0", "port": 5353, "service": "mDNS"},
                           {"proto": "udp", "address": "0.0.0.0", "port": 5355, "service": "LLMNR"}]
}
```

### Playbook B — Cold-boot RNG sample screening with a HIL regression log

Collect a statistical baseline per board and boot. Record the report for trend comparisons. Use the platform's validated provisioning process for key generation.

```bash
python3 scripts/f1_subsys_validate.py --check rng --rng-source /dev/hwrng --sample-bytes 65536 \
    --label board-07 --sqlite hil/f1_runs.sqlite --out hil/trng_board-07.json
```

**Dry run with captured dumps** (the healthy source, then a source with bit 4 stuck at 0):

```bash
python3 scripts/f1_subsys_validate.py --check rng --rng-source f1_fixtures/trng_healthy.bin --sample-bytes 65536 --label board-07 --sqlite hil/f1_runs.sqlite --out hil/trng_board-07.json
```

```text
== Flipper One :: f1_subsys_validate 2.0.1 :: TRNG health
  [PASS] rng.min_entropy_mcv      7.5626 bits/byte           >= 6.50 (SP 800-90B 6.3.1)
  [PASS] rng.repetition_count     max repeat 3               < 5 (SP 800-90B 4.4.1)
  [PASS] rng.adaptive_proportion  max 8/512                  < 21 (SP 800-90B 4.4.2)
  [PASS] rng.shannon_entropy      7.9972 bits/byte           >= 7.80
  [PASS] rng.monobit_balance      ones=0.49957 z=-0.63       |z| <= 4.5
  [PASS] rng.longest_bit_run      18 bits                    <= 33
  VERDICT: PASS | chain head f6b9e3522ebff407 | report -> hil/trng_board-07.json
  sqlite: run #1 stored (label=board-07); last 1 runs for this label: 1 PASS / 0 FAIL
```

```bash
python3 scripts/f1_subsys_validate.py --check rng --rng-source f1_fixtures/trng_stuck_bit.bin --sample-bytes 65536 --label board-07 --sqlite hil/f1_runs.sqlite
```

```text
== Flipper One :: f1_subsys_validate 2.0.1 :: TRNG health
  [PASS] rng.min_entropy_mcv      6.6932 bits/byte           >= 6.50 (SP 800-90B 6.3.1)
  [PASS] rng.repetition_count     max repeat 3               < 5 (SP 800-90B 4.4.1)
  [PASS] rng.adaptive_proportion  max 12/512                 < 21 (SP 800-90B 4.4.2)
  [FAIL] rng.shannon_entropy      6.9985 bits/byte           >= 7.80
  [FAIL] rng.monobit_balance      ones=0.43716 z=-91.00      |z| <= 4.5
  [PASS] rng.longest_bit_run      20 bits                    <= 33
  VERDICT: FAIL | chain head 52e5e148b9d641ec
  sqlite: run #2 stored (label=board-07); last 2 runs for this label: 1 PASS / 1 FAIL
```

Note that the stuck bit **passes** the min-entropy gate on its own (128 equiprobable symbols still give ~7 bits of MCV entropy before the confidence bound) and is caught by monobit and Shannon. That is why the harness layers independent tests instead of trusting one estimator.

Query the regression log with any SQLite client, or from Python:

```bash
python3 -c "import sqlite3; [print(r) for r in sqlite3.connect('hil/f1_runs.sqlite').execute('SELECT id, generated_utc, label, verdict, substr(head_hash,1,16) FROM runs')]"
```

```text
(1, '2025-12-07T09:33:20Z', 'board-07', 'PASS', 'f6b9e3522ebff407')
(2, '2025-12-07T09:33:20Z', 'board-07', 'FAIL', '52e5e148b9d641ec')
```

Re-verify any stored report later, offline:

```bash
python3 scripts/f1_subsys_validate.py --verify-report hil/trng_board-07.json
```

```text
[PASS] hil/trng_board-07.json: hash chain intact
       schema=f1.subsys.validate.v2 steps=3 sealed_verdict=PASS head=f6b9e3522ebff407...
```

---

## 4. Calibration (`--self-test`)

Runs in well under a second and exits `0` only if every control behaves:

| Control | Expected |
| :--- | :--- |
| Deterministic SHA-256 DRBG sample | accepted |
| 4-bit source (16 symbols) | rejected by MCV (H ≈ 3.8) |
| Bit 4 stuck at 0 | rejected by monobit and Shannon |
| Healthy sample with a 6-byte `0xA5` burst | rejected by **RCT only** |
| 100-byte sample | refused (input error path) |
| Isolated `/proc/net` snapshot | accepted |
| Untrusted-LAN snapshot | 5 leak classes detected, gateway decoded as `192.168.1.1` |
| Missing `/proc/net` (non-Linux host) | FAIL when isolated, SKIP in inventory mode |
| Report chain | verifies; payload edit and verdict flip both detected |

```bash
python3 scripts/f1_subsys_validate.py --self-test
```

The controls use `raise`, not `assert`, so they still run under `python3 -O`.

---

## 5. CLI Reference

```text
--self-test | --demo {isolated-ok,untrusted-lan-leak,stuck-trng} | --write-demo-fixtures DIR | --verify-report FILE
--check {all,net,rng}        subsystems to validate (default: all)
--rng-source PATH            TRNG device or captured dump (default: /dev/hwrng)
--sample-bytes N             8192..1048576 (default: 16384)
--read-timeout S             seconds to collect the sample (default: 10)
--net-snapshot DIR           audit copied /proc/net files instead of the live host
--expect-isolated            enforce the isolation profile (otherwise inventory mode)
--label TEXT                 run label (board serial, station id)
--sqlite DB                  append the sealed report to a SQLite regression log
--out FILE                   write the sealed JSON report
--json                       print the JSON report instead of the text summary
```

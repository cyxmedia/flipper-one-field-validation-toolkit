# Flipper One Field Validation Toolkit

**English** · [Español](README.es.md)

Four standard-library diagnostic tools and an optional inference regression tool for **Flipper One** — Rockchip RK3576 (ARM64, 6 TOPS NPU), dual Gigabit Ethernet (`eth0` / `eth1`, RTL8211F-CG), and the RP2350B co-processor (dual Cortex-M33 + dual Hazard3 RISC-V @ 150 MHz) — with hardware-free demos and SHA-256 hash-chained reports.

| Tool | Answers the question | Grounded in | Spec & field playbooks |
| :--- | :--- | :--- | :--- |
| [`f1_subsys_validate.py`](scripts/f1_subsys_validate.py) | *Does the host snapshot match the isolation profile? Does the RNG sample pass the health screen?* | NIST SP 800-90B (MCV, RCT, APT), `/proc/net` | [Testing harness](docs/flipper_one_testing_harness_spec.md) |
| [`f1_net_guard_bridge.py`](scripts/f1_net_guard_bridge.py) | *Does the planned or exported ruleset pass the static bridge or tunnel checks?* | Atomic nftables, cgroups v2 | [L2 tap & leak-guard](docs/flipper_one_l2_isolation_bridge_spec.md) |
| [`f1_mcu_timing_tvla.py`](scripts/f1_mcu_timing_tvla.py) | *Do these timing samples show a detectable mean difference? Do test boot samples pass the statistical checks?* | ISO/IEC 17825 Welch t-test (\|t\| ≤ 4.5) | [RP2350B timing lab](docs/flipper_one_tvla_timing_entropy_spec.md) |
| [`f1_npu_flow_triage.py`](scripts/f1_npu_flow_triage.py) | *Which flows warrant review? What throughput does the CPU reference benchmark reach?* | Robust modified z-score, duty-cycle pacing | [Flow triage & benchmark](docs/flipper_one_npu_flow_anomaly_spec.md) |
| [`f1_npu_regression.py`](scripts/f1_npu_regression.py) | *Do CPU and Mesa Teflon/Rocket agree on the same quantized model and inputs?* | Deterministic fixtures, quantized output tolerance, invocation latency | [MobileNet V1 regression](docs/flipper_one_npu_regression.md) |

## Thirty-second tour (no hardware required)

```bash
python3 scripts/f1_subsys_validate.py --demo untrusted-lan-leak
python3 scripts/f1_net_guard_bridge.py --demo tampered-gateway
python3 scripts/f1_mcu_timing_tvla.py --demo leaky-pin-compare
python3 scripts/f1_npu_flow_triage.py --demo c2-beacon-triage
```

Each demo prints a pass/fail table and exits `1` when it detects the issue in the simulated input. Example excerpt:

```text
== Flipper One :: f1_mcu_timing_tvla 2.0.1 :: demo 'leaky-pin-compare'
  [FAIL] tvla.welch_t      |t|=83.05                  <= 4.5 (ISO/IEC 17825)
  [FAIL] tvla.replication  halves t=+62.24/+55.68     leak must replicate in both halves to be confirmed
  [INFO] tvla.mean_delta   +601.51 cycles             fixed 19094.8 vs random 18493.3
  [PASS] tvla.samples      2000+2000                  >= 100/class; skipped=0 clipped=0
  VERDICT: FAIL | chain head …
```

The passing counterparts: `--demo isolated-ok`, `--demo field-gateway`, `--demo patched-ct-compare`, `--demo clean-baseline`.

## CPU and Teflon/Rocket regression

The companion tool uses the same fixed-shape, quantized TFLite model and deterministic inputs on both backends. It compares all output elements, records latency, and checks for evidence of Teflon/Rocket use. Real model runs use NumPy and LiteRT or TensorFlow Lite. The original four tools remain standard-library only.

```bash
python3 scripts/f1_npu_regression.py --demo match
```

The [board test guide](docs/flipper_one_npu_regression.md) pins the MobileNet V1 UINT8 model by SHA-256 and includes both CPU-only and board commands. A synthetic report and a real x86_64 CPU run are in [examples](examples/).

## Calibration gate (`--self-test`)

The original four tools ship positive and negative controls. The controls exercise known-good inputs, known-bad inputs and report tampering. Each runs in well under two seconds and exits `0` only if all controls behave:

```bash
python3 scripts/f1_subsys_validate.py --self-test
python3 scripts/f1_net_guard_bridge.py --self-test
python3 scripts/f1_mcu_timing_tvla.py --self-test
python3 scripts/f1_npu_flow_triage.py --self-test
```

```text
== f1_subsys_validate 2.0.1 self-test (positive + negative calibration controls)
  [PASS] healthy DRBG sample accepted                         H_mcv=7.1913 b/B, z=-2.02
  [PASS] 4-bit degraded source rejected (MCV)                 H_mcv=3.8178 b/B rejected
  [PASS] stuck-bit source rejected (monobit/Shannon)          ones=0.435394, z=-46.8 rejected
  [PASS] transient stuck burst rejected (RCT)                 6x 0xA5 burst caught by RCT only (cutoff 5)
  ...
SELF-TEST PASS (10/10 controls, 0.07 s)
```

Controls are written with explicit checks rather than `assert`, so they still run under `python3 -O`.

## Working with files instead of demos

Each of the original four tools can write its sample inputs to disk, so every command in the playbooks can be run verbatim:

```bash
python3 scripts/f1_subsys_validate.py --write-demo-fixtures f1_fixtures
python3 scripts/f1_net_guard_bridge.py --write-demo-fixtures f1_fixtures
python3 scripts/f1_mcu_timing_tvla.py --write-demo-fixtures f1_fixtures
python3 scripts/f1_npu_flow_triage.py --write-demo-fixtures f1_fixtures
```

```bash
python3 scripts/f1_mcu_timing_tvla.py --traces f1_fixtures/tvla_leaky_pin_compare.jsonl --out reports/tvla_v1.json
python3 scripts/f1_net_guard_bridge.py --profile leak-guard --audit-ruleset f1_fixtures/nft_leak_guard_tampered.txt
python3 scripts/f1_npu_flow_triage.py --flows f1_fixtures/flows_incident.jsonl --duty-ratio 0.10 --out reports/triage.json
```

## Tamper-evident reports

`--out FILE` writes a sealed JSON report. The chain always has the same shape — a `meta` record (schema, tool version, UTC timestamp, Python version, machine), the evidence records, and a `summary` with the verdict — and every step commits to the previous one:

```text
state_hash[i] = SHA-256( canonical_json({"step": i, "prev": state_hash[i-1], "payload": payload[i]}) )
state_hash[-1] = "000…0" (64 zeros);  head_hash = state_hash[last]
canonical_json = sorted keys, compact separators, ASCII, no NaN/Infinity
```

All five tools can verify reports produced by any of the others, offline:

```bash
python3 scripts/f1_subsys_validate.py --verify-report reports/tvla_v1.json
```

```text
[PASS] reports/tvla_v1.json: hash chain intact
       schema=f1.mcu.tvla.v2 steps=3 sealed_verdict=FAIL head=…
```

Editing any payload value, relinking a step, or changing the top-level verdict makes verification fail with exit code `1`. Chain heads differ between runs because the timestamp is sealed (and, for flow triage and the benchmark, the measured pacing and timings too); set `SOURCE_DATE_EPOCH` for reproducible timestamps. A bare hash chain proves internal consistency, not authorship: to bind a report to a device or operator, sign `head_hash` with an existing key (for example `ssh-keygen -Y sign`).

## Conventions shared by the four original tools

| Convention | Behaviour |
| :--- | :--- |
| Dependencies | Python 3 standard library only (tested on 3.9 and 3.14); targets a minimal Debian ARM64 rootfs |
| Network | No network calls, no daemons, no background threads |
| System state | Runtime inspection is read-only. Exports and the optional SQLite log write to user-selected paths. The bridge CLI renders plans and scripts in dry-run mode. |
| Exit codes | `0` pass · `1` validation / audit failure (or findings) · `2` CLI or input error |
| Output | Human-readable table by default; `--json` prints the sealed report; `--out FILE` writes it atomically |
| Input errors | Malformed snapshot, trace and flow records report the input line. Short RNG reads return `2`. Missing snapshot sources return `1` with `--expect-isolated` and appear as incomplete evidence in inventory mode. |
| Help | `--help` on every tool ends with copy-pasteable examples |

## Repository layout

```text
LICENSE                                      MIT
README.md                                    English
README.es.md                                 Español
docs/
  flipper_one_testing_harness_spec.md        /proc/net isolation + TRNG health (SP 800-90B)
  flipper_one_l2_isolation_bridge_spec.md    ghost L2 tap, fail-closed leak-guard, cgroups v2
  flipper_one_tvla_timing_entropy_spec.md    RP2350B TVLA (ISO/IEC 17825) + cold-boot seeds
  flipper_one_npu_flow_anomaly_spec.md       offline flow triage + CPU INT8 baseline
  flipper_one_npu_regression.md              MobileNet V1 CPU/Teflon comparison
scripts/
  f1_subsys_validate.py
  f1_net_guard_bridge.py
  f1_mcu_timing_tvla.py
  f1_npu_flow_triage.py
  f1_npu_regression.py
examples/                                   synthetic and measured CPU reports
tests/                                      inference regression controls
```

## Scope

The isolation report covers Linux host state. The bridge audit covers the exported or generated ruleset. Verifying actual traffic requires a capture on an isolated test bench.

The RNG and timing checks screen the supplied samples. A passing result supplies regression evidence for those inputs. Entropy-source validation, key provisioning decisions and a constant-time guarantee require separate evidence. Use only non-secret test data with `--seeds`.

The flow tool scores offline metadata for review. Its `--bench` mode reports a pure-Python CPU baseline and identifies that backend in the output.

## License

[MIT](LICENSE). Every script carries an `SPDX-License-Identifier: MIT` header. MIT is GPL-compatible, so the tools can be vendored into the GPL-3.0 Flipper One repositories as well as the MIT-licensed ones. Contributions are accepted under the same license; sign off each commit (`git commit -s`, Developer Certificate of Origin 1.1).

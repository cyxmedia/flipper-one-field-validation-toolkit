# Offline Flow Triage & RK3576 Baseline Compute Benchmark

**Tool:** [`scripts/f1_npu_flow_triage.py`](../scripts/f1_npu_flow_triage.py) · **Target:** RK3576 (4× Cortex-A72 + 4× Cortex-A53, 6 TOPS NPU), offline Linux userspace · **Sub-projects:** Linux, Testing

Two jobs that belong on the device rather than in the cloud:

* **Flow triage (`--flows`):** score exported flow metadata from the bridge for command-and-control beacons, cleartext bulk transfers and statistical outliers — with zero network I/O, so customer traffic never leaves Flipper One.
* **Baseline compute benchmark (`--bench`):** a deterministic INT8 GEMM that measures sustained throughput under duty-cycle pacing, watches SoC temperature and CPU frequency, and verifies golden checksums. The report identifies the CPU implementation as `backend: cpu_python`. The [MobileNet regression tool](flipper_one_npu_regression.md) measures inference through CPU and Mesa Teflon/Rocket using the same quantized model and inputs.

---

## 1. Why This Matters on Flipper One

| Flipper One trait | Consequence |
| :--- | :--- |
| Inline position between two Ethernet ports | It sees exactly the flows an incident responder wants, but the capture belongs to the customer. Triage must run locally and leave nothing on the wire. |
| Battery and passive cooling | Analysis competes with packet forwarding for power and thermal headroom. The cooperative governor caps the triage's own duty cycle (default 10%); combine it with the cgroups v2 quota from `f1_net_guard_bridge.py` for a kernel-enforced ceiling. |
| Big.LITTLE CPU with DVFS + 6 TOPS NPU | Throughput depends on which cluster runs the work and on the current frequency. A reproducible CPU baseline with telemetry makes later NPU offload claims measurable, and golden checksums catch silent miscomputation under aggressive DVFS or undervolting. |
| ARM64 Debian, no package installs in the field | Python 3 standard library only; no NumPy, no RKNN import. |

---

## 2. Architecture

```text
 flows.jsonl (or stdin) ──► parse + validate (line numbers, ranges)
                               │
                               ▼
              ┌──────── DutyPacer (cooperative, q = --duty-ratio) ────────┐
              │ slice: build peer-group baselines (median / MAD per       │
              │        proto/port group with ≥ 8 flows, global fallback)  │
              │ slices of --batch-size flows: score each flow             │
              │ after every slice: sleep active·(1−q)/q                   │
              └───────────────────────────────────────────────────────────┘
                               │
     indicators per flow:      ▼
       periodic_beacon      cv = iat_std / iat_mean ≤ 0.10, period ≥ 1 s, ≥ 8 events      → HIGH
       low_entropy_burst    entropy ≤ 3.5 bits/byte, ≥ 64 KiB, ≥ 50 packets/s            → HIGH
       statistical_outlier  modified z = |x − median| / (MAD/0.6745) ≥ 3.5 on any feature → LOW
                               │
                               ▼
                    seal_report() → SHA-256 chain → --out triage.json
```

**Features** (per flow): payload entropy (bits/byte), `log2(bytes per packet)`, `log2(mean inter-arrival ms)`.
**Why median/MAD:** network features are heavy-tailed, and a mean/standard-deviation z-score is dragged toward the very outlier it should detect (with *n* flows the largest attainable classic z is (n−1)/√n, so fewer than 15 flows can never reach 3.5). The modified z-score (Iglewicz & Hoaglin) is robust to that. When MAD is zero the tool falls back to the scaled mean absolute deviation, and each feature has a minimum meaningful spread (0.15 bit/byte entropy, 0.25 and 0.5 octaves for size and timing), so a tight peer group does not flag ordinary jitter. With fewer than 8 flows the statistical layer is skipped and only the behavioural indicators run.

**Peer groups:** HTTPS flows are compared with HTTPS flows (`tcp/443`), DNS with DNS (`udp/53`); services with fewer than 8 flows fall back to the global baseline.

### Benchmark

```text
 A, B: deterministic INT8 matrices (values −128..127), C = A·B with INT32 accumulation
 per round:  time GEMM (excluding pacing sleep) → MOPS = 2·dim³ / t
             sha256(C as little-endian int32)[:16] → must equal the golden value
             read /sys/class/thermal/thermal_zone*/temp and cpufreq (read-only, optional)
 between rounds: DutyPacer sleep
```

### Acceptance criteria

| Check | Basis | Pass criterion |
| :--- | :--- | :--- |
| `triage.periodic_beacons` | C2 implants check in on a timer with small jitter | 0 flows with `cv ≤ 0.10`, mean IAT ≥ 1 s, ≥ 8 events |
| `triage.low_entropy_bursts` | Encrypted traffic sits near 8 bits/byte; bulk data far below that is cleartext | 0 flows with entropy ≤ 3.5, ≥ 64 KiB and ≥ 50 pps |
| `triage.statistical_outliers` | Modified z-score, Iglewicz & Hoaglin | reported (`WARN` when not explained by a high-severity indicator) |
| `duty.achieved_ratio` | Cooperative budget | `active / (active + slept) ≤ target + 0.02` |
| `bench.checksum_stable` | Determinism | identical checksum in every round |
| `bench.golden_checksum` | Silent data corruption guard | equals the built-in golden value (dims 16, 32, 64, 128) |
| `bench.throughput_drift` | Thermal throttling / DVFS down-clocking | median MOPS of the late half ≥ 0.85 × early half (`WARN` otherwise) |
| `bench.soc_temperature` | Thermal headroom | `< 85 °C` (`WARN` otherwise; `SKIP` without thermal zones) |

Verdict and exit codes: `1` when any flow is HIGH severity or the benchmark miscomputes; `0` otherwise (outlier-only findings are warnings); `2` on CLI/input errors (malformed or empty JSONL with line numbers, `packets < 1`, entropy outside 0..8, negative values, duty ratio outside 0.01..1.0).

### Flow record schema

```json
{"flow_id": "10.20.0.37:51544->198.51.100.23:443/tcp", "proto": "tcp", "dst_port": 443,
 "packets": 180, "bytes": 53280, "duration_s": 5370.0,
 "iat_ms_mean": 30000.0, "iat_ms_std": 410.0, "payload_entropy": 7.62}
```

Required: `packets`, `bytes`, `iat_ms_mean` (alias `iat_ms`), `payload_entropy` (alias `entropy`). Optional: `iat_ms_std` (needed for beacon detection), `duration_s` (estimated from IAT when absent), `proto`, `dst_port`, `flow_id`. Any exporter that can produce these fields works — for example a small converter from a Zeek `conn.log` plus a payload-entropy pass, or a periodic conntrack snapshot on the bridge.

---

## 3. Field Playbooks

```bash
python3 scripts/f1_npu_flow_triage.py --write-demo-fixtures f1_fixtures
```

```text
[OK] f1_npu_flow_triage fixtures written to f1_fixtures/
     flows_incident.jsonl  (62 flows)
     flows_clean_baseline.jsonl  (60 flows)
```

### Playbook A — "Air-Gapped Incident & C2 Beacon Triage"

**Situation.** A client suspects a compromised workstation on a production floor. Their policy forbids uploading packet captures to third-party services. Flipper One sits inline (see the `l2-passive` profile), exports flow metadata, and triages it on the device while it keeps bridging — analysis paced toward a 10% duty cycle. Measure forwarding and power separately on the target.

```text
  workstations ─── switch ──── eth0 [ Flipper One: br_diag0 ] eth1 ──── core / firewall
                                        │
                                        │ flow export (JSONL, metadata only)
                                        ▼
                       f1_npu_flow_triage.py --duty-ratio 0.10
                       (cgroup f1_bg_telemetry, cpu.max "10000 100000")
                                        │
                                        ▼
                       sealed triage.json  ──► handed to the client, nothing uploaded
```

```bash
python3 scripts/f1_npu_flow_triage.py --flows f1_fixtures/flows_incident.jsonl --duty-ratio 0.10 --out reports/triage.json
```

```text
== Flipper One :: f1_npu_flow_triage 2.0.1 :: triage f1_fixtures/flows_incident.jsonl
  [PASS] triage.flows_scored          62 flows                   skipped=0; baselines=*,tcp/443,udp/53
  [FAIL] triage.periodic_beacons      1 flow(s)                  cv <= 0.1, period >= 1s, >= 8 events
  [FAIL] triage.low_entropy_bursts    1 flow(s)                  entropy <= 3.5, >= 64 KiB, >= 50 pps
  [INFO] triage.statistical_outliers  2 flow(s)                  modified z >= 3.5 vs peer group
  [PASS] duty.achieved_ratio          0.100                      target 0.1 (2 slices)
  VERDICT: FAIL | chain head 59691b9b60e7c251 | report -> reports/triage.json
  Findings:
   HIGH 10.20.0.12:49822->203.0.113.50:21/tcp        statistical_outlier+low_entropy_burst  z=25.659 cv=0.7308 H=2.71
   HIGH 10.20.0.37:51544->198.51.100.23:443/tcp      statistical_outlier+periodic_beacon    z=8.566  cv=0.0137 H=7.62
```

The chain head differs on every run even with `SOURCE_DATE_EPOCH` set, because the measured pacing (`active_s`, `slept_s`) is sealed as evidence of duty-cycle compliance.

Reading the result:

* **`10.20.0.37 → 198.51.100.23:443`** — 180 TLS-encrypted check-ins (entropy 7.62) every 30 s with 1.4% jitter over 90 minutes. Ordinary HTTPS on the same segment has a coefficient of variation between 0.8 and 2.4. Classic beacon.
* **`10.20.0.12 → 203.0.113.50:21`** — 22 MB over FTP in 41 s at 2.7 bits/byte: an unencrypted bulk upload, likely staged data leaving in clear text.

The sealed report keeps every flagged flow with its evidence:

```json
{
  "flow_id": "10.20.0.37:51544->198.51.100.23:443/tcp",
  "service": "tcp/443",
  "severity": "high",
  "indicators": ["statistical_outlier", "periodic_beacon"],
  "anomaly_score": 8.566,
  "baseline": "tcp/443",
  "iat_cv": 0.0137,
  "pps": 0.034,
  "payload_entropy": 7.62,
  "bytes_total": 53280,
  "packets": 180
}
```

Control run on the same segment without the two incident flows — no high-severity findings, exit `0`:

```bash
python3 scripts/f1_npu_flow_triage.py --flows f1_fixtures/flows_clean_baseline.jsonl
```

Kernel-enforced budget on the device (the cooperative pacer keeps the duty cycle; the cgroup makes it a hard limit even if the parser misbehaves):

```bash
# on the device (systemd)
systemd-run --scope --slice=f1_bg_telemetry.slice -p CPUQuota=10% -p MemoryHigh=256M -p MemorySwapMax=0 -- \
  python3 scripts/f1_npu_flow_triage.py --flows flows.jsonl --duty-ratio 0.10 --out reports/triage.json
```

### Playbook B — "RK3576 Baseline Compute & Thermal Pacing Benchmark"

**Situation.** Before you attach a quantized RKNN anomaly model to the NPU, you want a CPU reference: what sustained INT8 throughput the device achieves inside its pacing budget, whether the result stays bit-exact across rounds (a marginal DVFS table or undervolt shows up as checksum drift long before it crashes), and how much throughput falls as the enclosure warms up.

```text
  round 1 ─ GEMM ─ sleep ─ round 2 ─ GEMM ─ sleep ─ … ─ round N
     │                │                       │
     ├ MOPS           ├ MOPS                  ├ MOPS        → drift = median(late half) / median(early half)
     ├ checksum       ├ checksum              ├ checksum    → must all equal the golden value
     └ temp / MHz     └ temp / MHz            └ temp / MHz  → /sys/class/thermal, cpufreq (read-only)
```

```bash
python3 scripts/f1_npu_flow_triage.py --bench --bench-dim 64 --bench-rounds 6 --duty-ratio 0.5 --out reports/bench.json
```

Output on a development workstation (no thermal zones exposed, so the temperature check is skipped; on Flipper One it reads the RK3576 sensors):

```text
== Flipper One :: f1_npu_flow_triage 2.0.1 :: INT8 benchmark
  [PASS] bench.checksum_stable   598e9289b4f8c829           identical across 6 rounds
  [PASS] bench.golden_checksum   598e9289b4f8c829           silent-data-corruption guard (DVFS/undervolt)
  [INFO] bench.throughput        100.799 MOPS median        64^3 INT8 MAC x2 per round
  [PASS] bench.throughput_drift  late/early=0.9528          >= 0.85 (thermal throttling / DVFS down-clock)
  [SKIP] bench.soc_temperature   n/a (no thermal zones)     < 85 C
  VERDICT: PASS | chain head 2ab6da9f30c4108b | report -> reports/bench.json
```

Suggested protocol on the device:

1. Run once at `--duty-ratio 1.0 --bench-rounds 30` from a cold start to see the throttling curve (`samples[].max_temp_c`, `max_cpu_mhz` in the JSON).
2. Run at `--duty-ratio 0.10` to confirm the paced workload stays cool and stable. Very low duty cycles can legitimately *reduce* per-round throughput because the governor lowers the clock between slices; the drift check reports that as a `WARN`, not a failure.
3. Store the sealed report next to the RKNN model's own benchmark; compare `mops_median` and temperature for the same task.

Absolute MOPS from pure Python are an interpreter-bound reference, not the SoC's peak. They are comparable across runs and firmware versions on the same image, which is the point.

---

## 4. Calibration (`--self-test`)

| Control | Expected |
| :--- | :--- |
| Incident capture | exactly the beacon and the FTP burst flagged HIGH, with the right indicators |
| Clean baseline | no HIGH findings |
| 4 flows (below baseline minimum) | statistics skipped; beacon heuristic still fires |
| 20 identical flows (zero MAD and zero mean absolute deviation) | no division by zero, no findings |
| `packets: 0`, entropy 9.5, negative bytes, missing IAT, invalid JSON, non-object, empty input | refused |
| Duty pacer on a virtual clock, q = 0.10 | achieved ratio 0.100; q = 0 refused |
| 16×16 INT8 GEMM | matches golden checksum, deterministic, operands within INT8 |
| Report chain | verifies; edited summary detected |

```bash
python3 scripts/f1_npu_flow_triage.py --self-test
```

---

## 5. CLI Reference

```text
--self-test | --demo {c2-beacon-triage,clean-baseline,rk3576-benchmark} | --write-demo-fixtures DIR | --verify-report FILE
--flows FILE|-          flow metadata JSONL
--skip-invalid          skip malformed lines instead of failing
--z-threshold Z         modified z-score threshold (default: 3.5)
--duty-ratio Q          0.01..1.0 (default: 0.10)
--batch-size N          flows per paced slice (default: 256)
--top N                 findings printed in text mode (default: 10)
--bench                 run the INT8 GEMM benchmark (combinable with --flows)
--bench-dim N           8..128 (default: 64)
--bench-rounds N        1..100 (default: 5)
--out FILE / --json     sealed report to file / stdout
```

# RP2350B Timing Side-Channel Lab (TVLA) & Cold-Boot Entropy Audit

**Tool:** [`scripts/f1_mcu_timing_tvla.py`](../scripts/f1_mcu_timing_tvla.py) · **Target:** Flipper One RP2350B MCU (dual Cortex-M33 + dual Hazard3 RISC-V @ 150 MHz) → UART → RK3576 Linux · **Sub-projects:** MCU Firmware, Testing

Flipper One pairs its Linux SoC with an RP2350B microcontroller that exposes GPIO, UART, SPI and SWD on the headers. That puts a deterministic, cycle-accurate instrument next to a full Linux analysis host in one pocket device. This tool is the analysis half:

* **TVLA (`--traces`):** non-specific *fixed-vs-random* Test Vector Leakage Assessment with Welch's t-test, the method standardised in ISO/IEC 17825. It compares the mean timing of the supplied fixed and random samples.
* **Cold-boot seed audit (`--seeds`):** check supplied non-secret boot test samples for duplicates, distance, bias and stuck bits.

---

## 1. Why This Matters on Flipper One

| Flipper One trait | How the tool uses it |
| :--- | :--- |
| RP2350B with PIO state machines and GPIO at 150 MHz (≈ 6.7 ns per cycle) | The MCU drives a **trigger** GPIO into the target, timestamps the target's **response** edge, and reports the delta in cycles. PIO timing is not disturbed by Linux scheduling. |
| Cortex-M33 cores | For code running *on the RP2350B itself* (your own firmware's PIN or MAC check), the M33 cycle counter can time the routine directly. |
| UART link MCU → RK3576 | The MCU streams one JSON object per measurement; the analyser reads `--traces -` from the serial device with O(1) memory, so arbitrarily long acquisitions fit on the device. |
| GPIO headers | A manufacturer test rig can provide non-secret boot samples. |
| Offline Linux host in the same enclosure | Results are computed and sealed on the device; no capture data leaves it. |

---

## 2. Architecture & Statistics

```text
 ┌──────────────────────── RP2350B firmware (reference loop) ───────────────────────┐
 │ for i in range(N):                                                               │
 │   cls   = random_choice(fixed, random)          # interleave classes randomly    │
 │   input = FIXED_INPUT if cls == fixed else random_input()                        │
 │   send input to target (UART/SPI), raise TRIGGER GPIO                            │
 │   cycles = PIO edge-to-edge count until RESPONSE GPIO                            │
 │   uart_print('{"seq":%d,"class":"%s","cycles":%d}\n')                            │
 └───────────────────────────────────────────────┬──────────────────────────────────┘
                                                 │ UART, JSONL
 ┌───────────────────────── RK3576: f1_mcu_timing_tvla.py ──────────────────────────┐
 │ parse line → class / value (cycles | ns | ticks) → clip outliers (optional)       │
 │ Welford(fixed), Welford(random) + interleaved halves A/B   — O(1) memory         │
 │ Welch t, Welch–Satterthwaite dof, replication check (t_A, t_B same sign > 4.5)   │
 │ seal_report() → SHA-256 chain → --out report.json                                │
 └───────────────────────────────────────────────────────────────────────────────────┘
```

Welch's statistic for the two classes:

$$t = \frac{\mu_F - \mu_R}{\sqrt{\dfrac{s_F^2}{N_F} + \dfrac{s_R^2}{N_R}}}$$

Means and variances are accumulated with Welford's algorithm, which stays accurate where the textbook `Σx² − (Σx)²/n` formula collapses: at a 4·10⁹ cycle offset the naive variance evaluates to `0` while Welford stays within 2·10⁻⁷ relative error (checked by the self-test against the exact `statistics.variance`).

Edge cases are explicit rather than accidental: both classes with zero variance and equal means give `t = 0` (PASS); zero variance with different means is reported as a saturated `t` (FAIL) instead of dividing by an epsilon.

### Acceptance criteria

| Check | Basis | Pass criterion |
| :--- | :--- | :--- |
| `tvla.welch_t` | ISO/IEC 17825 non-specific fixed-vs-random t-test | `\|t\| ≤ 4.5` (≈ 99.999% confidence threshold commonly used for TVLA) |
| `tvla.replication` | TVLA practice: a leak is confirmed when independent acquisitions agree | `FAIL` if both interleaved halves exceed 4.5 with the same sign; `WARN` if the overall test fails but halves disagree |
| `tvla.samples` | Statistical power | `≥ --min-samples` per class (default 100; floor 10); fewer is an input error, not a pass |
| `seed.collisions` | Seed uniqueness across resets | 0 duplicates |
| `seed.min_hamming` | Correlated seeds (timer- or counter-derived) | minimum pairwise distance `≥ 25%` of seed bits (all pairs up to 512 boots, consecutive pairs beyond) |
| `seed.monobit` | Bias across all boots | `\|z\| ≤ 4.5` |
| `seed.stuck_bits` | Bit positions constant across every boot | 0 positions (evaluated from 20 boots; P(random bit constant) = 2⁻¹⁹) |
| Seed input | Usable audit | ≥ 16 boots (`--min-boots`), ≥ 8-byte seeds, all the same length, valid hex (`0x` prefix and `:` separators accepted) |

Input hygiene: every malformed line is an input error with its line number (exit `2`), including non-numeric or boolean values, `NaN`/`Infinity`, negative timings, unknown classes and mixed units. On a noisy UART, `--skip-invalid` counts and skips non-JSON lines (boot banners) instead. `--clip-above N` drops interrupt or preemption outliers above a fixed ceiling, still in O(1) memory.

Exit codes: `0` statistical checks passed on the supplied data · `1` a check failed · `2` CLI/input error. The TVLA report exposes `outcome`; its legacy `constant_time_pass` field indicates the statistical threshold result.

---

## 3. Field Playbooks

Generate the sample captures once:

```bash
python3 scripts/f1_mcu_timing_tvla.py --write-demo-fixtures f1_fixtures
```

```text
[OK] f1_mcu_timing_tvla fixtures written to f1_fixtures/
     tvla_leaky_pin_compare.jsonl  (4000 records)
     tvla_patched_ct_compare.jsonl  (4000 records)
     coldboot_seeds_healthy.jsonl  (64 records)
     coldboot_seeds_weak.jsonl  (64 records)
```

### Playbook A — Compare simulated timing traces

```bash
python3 scripts/f1_mcu_timing_tvla.py --traces f1_fixtures/tvla_leaky_pin_compare.jsonl --out reports/tvla_simulated.json
python3 scripts/f1_mcu_timing_tvla.py --traces f1_fixtures/tvla_patched_ct_compare.jsonl
```

The first fixture produces a mean difference above the threshold and exits `1`. The second produces no detectable mean difference in the supplied samples and exits `0`. Preserve the input units and report any discarded rows when comparing datasets.

### Playbook B — Screen boot samples

```bash
python3 scripts/f1_mcu_timing_tvla.py --seeds f1_fixtures/coldboot_seeds_weak.jsonl --out reports/coldboot.json
python3 scripts/f1_mcu_timing_tvla.py --seeds f1_fixtures/coldboot_seeds_healthy.jsonl
```

Use synthetic or explicitly non-secret data from test builds. Keep production seeds out of serial output, fixture files and reports. The JSON report records statistical results, including sample counts and duplicate counts.

---

## 4. Calibration (`--self-test`)

| Control | Expected |
| :--- | :--- |
| Constant-time compare capture | `\|t\| ≤ 4.5` |
| Early-exit compare capture | `\|t\| > 4.5`, replicated in both halves |
| Random-vs-random split of one population (null control) | `\|t\| ≤ 4.5` |
| 3-cycle leak under 10-cycle Gaussian jitter, 5000 samples/class | detected |
| Welford at a 4·10⁹ offset vs. exact `statistics.variance` | relative error < 10⁻⁶ |
| Zero-variance classes (equal / unequal means) | `t = 0` PASS / saturated FAIL |
| Malformed JSON, boolean, NaN, unknown class, mixed units, empty input | refused |
| Healthy vs. timer-seeded cold-boot seeds; bad hex / odd length / empty seed | PASS vs. FAIL; refused |
| Report chain | verifies; an edited t-value is detected |

```bash
python3 scripts/f1_mcu_timing_tvla.py --self-test
```

---

## 5. CLI Reference

```text
--self-test | --demo {leaky-pin-compare,patched-ct-compare,cold-boot-healthy,cold-boot-weak}
  | --write-demo-fixtures DIR | --verify-report FILE | --traces FILE|- | --seeds FILE|-
--value-key {cycles,ns,ticks}   timing field (default: auto-detect, one unit per file)
--threshold T                   |t| threshold (default: 4.5)
--min-samples N                 per class (default: 100, floor 10)
--clip-above V                  drop samples above V (interrupt outliers)
--skip-invalid                  skip malformed lines (UART noise) instead of failing
--min-boots N                   cold-boot cycles required (default: 16)
--out FILE / --json             sealed report to file / stdout
```

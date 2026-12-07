# MobileNet V1 regression on RK3576

Compare CPU inference with inference through Mesa Teflon and Rocket using the same quantized model and the same inputs. Start with **MobileNet V1 UINT8**, the first user-space test proposed in the Flipper One discussion. The comparison measures numerical agreement and invocation latency. Synthetic inputs make the run reproducible and carry no classification labels.

[Flipper One issue #55](https://github.com/flipperdevices/flipperone-linux-build-scripts/issues/55) · [Mesa Teflon documentation](https://docs.mesa3d.org/teflon.html)

## 1. Prepare the model and runtime

For model runs, use NumPy and a compatible build of LiteRT (`ai-edge-litert`) or TensorFlow Lite (`tflite-runtime`). On Linux x86_64 this release ran with Python 3.12 and LiteRT 2.4.1. On ARM64, use a runtime build that matches the board's Python, the platform libraries and the external delegate.

For the x86_64 reference environment:

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install numpy ai-edge-litert==2.4.1
```

Obtain the original TensorFlow archive and extract the single model. This repository distributes the harness and example reports. It does not redistribute the model or the runtime. Once those prerequisites are available locally, all tool modes run offline.

```bash
curl -fL https://storage.googleapis.com/download.tensorflow.org/models/mobilenet_v1_2018_08_02/mobilenet_v1_1.0_224_quant.tgz \
  -o mobilenet_v1_quant.tgz
tar -xOzf mobilenet_v1_quant.tgz ./mobilenet_v1_1.0_224_quant.tflite \
  > mobilenet_v1_1.0_224_quant.tflite

model=mobilenet_v1_1.0_224_quant.tflite
model_sha=ecc3a67c47c5a609ec35f6a58a7d97532834e43df4cb7d3f1204a8164b7d20dd
```

The harness accepts fixed-shape models with per-tensor quantized `int8` or `uint8` input and output tensors. A mismatched model hash stops the run before interpreter creation.

## 2. Run the tests

**Check the reporting path without hardware or extra packages.** The match and mismatch demos simulate quantized output values and report no timings.

```bash
python3 scripts/f1_npu_regression.py --demo match
python3 scripts/f1_npu_regression.py --demo mismatch
python3 -m unittest discover -s tests
```

**Record the CPU baseline.** The two example commands use the same generator, seed, warmup count, number of cases and measured calls per case.

```bash
python3 scripts/f1_npu_regression.py --model "$model" --expect-model-sha256 "$model_sha" \
  --cpu-only --cases 3 --runs 10 --warmup 3 --threads 1 --out reports/cpu.json
```

**Compare CPU and Teflon on the RK3576 board.** Set `TEFLON_LIBRARY` to the absolute path of the tested Mesa build's `libteflon.so`. Set `MESA_REVISION` to the commit or version of that build. Run under an account with access to the board's Rocket device. Keep the CPU and delegate runs on the same board, using the same executable and model bytes.

```bash
python3 scripts/f1_npu_regression.py --model "$model" --expect-model-sha256 "$model_sha" \
  --delegate "${TEFLON_LIBRARY:?Set TEFLON_LIBRARY to the tested libteflon.so}" \
  --mesa-revision "${MESA_REVISION:?Set MESA_REVISION to the tested Mesa revision}" \
  --cases 3 --runs 10 --warmup 3 --threads 1 --tolerance-lsb 1 \
  --out reports/rk3576-cpu-teflon.json
```

## 3. Read the report

| Evidence | What the report records |
| --- | --- |
| Inputs | SHA-256 of the model and of every input buffer, tensor shape and quantization, generator version and seed. Both interpreters receive identical buffers. |
| Correctness | Failure count and largest absolute error per output tensor in integer quantization steps (LSBs). The default allows one step per element. Use `--tolerance-lsb 0` for exact equality. Agree on the threshold before comparing builds. |
| Timings | Warmup runs excluded. CPU and delegate change order on alternating measured pairs. The report shows minimum, median and nearest-rank p95 for `invoke()` only. Input and output copies through the Python tensor APIs are outside that interval. |
| Backend | CPU built-in kernels run with default delegates disabled. For Teflon, the tool checks for delegated partitions and an open Rocket device introduced after delegate setup. It repeats these checks after measurement. |
| Environment | Device-tree board label when available, kernel release, machine architecture, Python, runtime and NumPy versions, Mesa revision and the delegate library SHA-256. |

The delegated-partition check uses the runtime's experimental Python inspection interface. A partition and an open Rocket device are evidence of the selected path. They do not measure full graph coverage or prove accelerator execution for every operator. Treat reported Teflon latency as end-to-end interpreter invocation latency for that configuration.

| Exit | Meaning |
| --- | --- |
| `0` | Outputs agree within tolerance, the synthetic match passed, or the CPU baseline completed with comparison status `not_run`. |
| `1` | At least one output element exceeded tolerance, or report integrity verification failed. |
| `2` | Model or environment error, or evidence of Teflon/Rocket use could not be established. No new measurement report is written. |

```bash
python3 scripts/f1_npu_regression.py --verify-report reports/rk3576-cpu-teflon.json
```

The [synthetic example](../examples/npu-regression-synthetic.json) has no hardware measurements. The [MobileNet V1 CPU example](../examples/mobilenet-v1-cpu-x86_64.json) is a real x86_64 run that exercised model loading, deterministic inputs and reporting. The RK3576 measurement remains to be collected.

## Suggested evidence for issue #55

Attach a verified board report and provide the Flipper OS build or kernel commit alongside the Mesa revision. Include the model hash, tolerance, maximum error and median/p95 per backend. If the run is inconclusive, share the error and the point at which the delegate or driver evidence was missing. To compare two builds, keep the model hash, input hashes, CPU thread count and warmup and run settings fixed.

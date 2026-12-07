# Flipper One Field Validation Toolkit

[English](README.md) · **Español**

Cuatro herramientas de diagnóstico que solo usan la biblioteca estándar de Python y una herramienta opcional de regresión de inferencia para **Flipper One** — Rockchip RK3576 (ARM64, NPU de 6 TOPS), doble Gigabit Ethernet (`eth0` / `eth1`, RTL8211F-CG) y el coprocesador RP2350B (doble Cortex-M33 + doble Hazard3 RISC-V a 150 MHz) — con demos que no necesitan hardware e informes encadenados con SHA-256.

> La documentación técnica de `docs/` y la salida de las herramientas están en inglés. Este archivo es la traducción del [README](README.md); si hay discrepancias, prevalece la versión en inglés.

| Herramienta | Pregunta que responde | Base | Especificación y playbooks |
| :--- | :--- | :--- | :--- |
| [`f1_subsys_validate.py`](scripts/f1_subsys_validate.py) | *¿La instantánea del host cumple el perfil de aislamiento? ¿La muestra del RNG supera el control de salud?* | NIST SP 800-90B (MCV, RCT, APT), `/proc/net` | [Testing harness](docs/flipper_one_testing_harness_spec.md) |
| [`f1_net_guard_bridge.py`](scripts/f1_net_guard_bridge.py) | *¿El ruleset planificado o exportado supera las comprobaciones estáticas del puente o del túnel?* | nftables atómico, cgroups v2 | [L2 tap & leak-guard](docs/flipper_one_l2_isolation_bridge_spec.md) |
| [`f1_mcu_timing_tvla.py`](scripts/f1_mcu_timing_tvla.py) | *¿Estas muestras de tiempo muestran una diferencia de medias detectable? ¿Las muestras de arranque de prueba superan las comprobaciones estadísticas?* | Test t de Welch según ISO/IEC 17825 (\|t\| ≤ 4,5) | [RP2350B timing lab](docs/flipper_one_tvla_timing_entropy_spec.md) |
| [`f1_npu_flow_triage.py`](scripts/f1_npu_flow_triage.py) | *¿Qué flujos merecen revisión? ¿Qué rendimiento alcanza el benchmark de referencia en CPU?* | z-score modificado robusto, ritmo por ciclo de trabajo | [Flow triage & benchmark](docs/flipper_one_npu_flow_anomaly_spec.md) |
| [`f1_npu_regression.py`](scripts/f1_npu_regression.py) | *¿Coinciden la CPU y Mesa Teflon/Rocket con el mismo modelo cuantizado y las mismas entradas?* | Fixtures deterministas, tolerancia sobre la salida cuantizada, latencia de invocación | [MobileNet V1 regression](docs/flipper_one_npu_regression.md) |

## Recorrido de treinta segundos (sin hardware)

```bash
python3 scripts/f1_subsys_validate.py --demo untrusted-lan-leak
python3 scripts/f1_net_guard_bridge.py --demo tampered-gateway
python3 scripts/f1_mcu_timing_tvla.py --demo leaky-pin-compare
python3 scripts/f1_npu_flow_triage.py --demo c2-beacon-triage
```

Cada demo imprime una tabla de PASS/FAIL y sale con `1` cuando detecta el problema en la entrada simulada. Extracto de ejemplo:

```text
== Flipper One :: f1_mcu_timing_tvla 2.0.1 :: demo 'leaky-pin-compare'
  [FAIL] tvla.welch_t      |t|=83.05                  <= 4.5 (ISO/IEC 17825)
  [FAIL] tvla.replication  halves t=+62.24/+55.68     leak must replicate in both halves to be confirmed
  [INFO] tvla.mean_delta   +601.51 cycles             fixed 19094.8 vs random 18493.3
  [PASS] tvla.samples      2000+2000                  >= 100/class; skipped=0 clipped=0
  VERDICT: FAIL | chain head …
```

Las variantes que pasan: `--demo isolated-ok`, `--demo field-gateway`, `--demo patched-ct-compare`, `--demo clean-baseline`.

## Regresión CPU frente a Teflon/Rocket

La herramienta complementaria ejecuta el mismo modelo TFLite cuantizado, de forma fija, con las mismas entradas deterministas en ambos backends. Compara todos los elementos de salida, registra la latencia y comprueba si hay evidencia de uso de Teflon/Rocket. Las ejecuciones con modelos reales usan NumPy y LiteRT o TensorFlow Lite. Las cuatro herramientas originales siguen usando solo la biblioteca estándar.

```bash
python3 scripts/f1_npu_regression.py --demo match
```

La [guía de prueba en placa](docs/flipper_one_npu_regression.md) fija el modelo MobileNet V1 UINT8 por SHA-256 e incluye comandos solo-CPU y comandos para la placa. En [examples](examples/) hay un informe sintético y una ejecución real en CPU x86_64.

## Control de calibración (`--self-test`)

Las cuatro herramientas originales incluyen controles positivos y negativos: entradas que deben pasar, entradas que deben fallar y detección de informes manipulados. Cada una tarda mucho menos de dos segundos y sale con `0` solo si todos los controles se comportan como se espera:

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

Los controles usan comprobaciones explícitas en lugar de `assert`, así que también se ejecutan con `python3 -O`.

## Trabajar con archivos en lugar de demos

Cada una de las cuatro herramientas originales puede escribir sus entradas de ejemplo en disco, de modo que todos los comandos de los playbooks se pueden ejecutar tal cual:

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

## Informes a prueba de manipulación

`--out FILE` escribe un informe JSON sellado. La cadena siempre tiene la misma forma — un registro `meta` (esquema, versión de la herramienta, marca de tiempo UTC, versión de Python, máquina), los registros de evidencia y un `summary` con el veredicto — y cada paso se compromete con el anterior:

```text
state_hash[i] = SHA-256( canonical_json({"step": i, "prev": state_hash[i-1], "payload": payload[i]}) )
state_hash[-1] = "000…0" (64 zeros);  head_hash = state_hash[last]
canonical_json = sorted keys, compact separators, ASCII, no NaN/Infinity
```

Las cinco herramientas pueden verificar, sin conexión, los informes generados por cualquiera de las demás:

```bash
python3 scripts/f1_subsys_validate.py --verify-report reports/tvla_v1.json
```

```text
[PASS] reports/tvla_v1.json: hash chain intact
       schema=f1.mcu.tvla.v2 steps=3 sealed_verdict=FAIL head=…
```

Modificar cualquier valor del payload, reenlazar un paso o cambiar el veredicto de nivel superior hace que la verificación falle con código de salida `1`. La cabeza de la cadena cambia entre ejecuciones porque la marca de tiempo está sellada (y, en el triaje de flujos y el benchmark, también el ritmo y los tiempos medidos); define `SOURCE_DATE_EPOCH` para obtener marcas de tiempo reproducibles. Una cadena de hashes por sí sola demuestra coherencia interna, no autoría: para vincular un informe a un dispositivo o a un operador, firma `head_hash` con una clave existente (por ejemplo, `ssh-keygen -Y sign`).

## Convenciones comunes a las cuatro herramientas originales

| Convención | Comportamiento |
| :--- | :--- |
| Dependencias | Solo la biblioteca estándar de Python 3 (probado en 3.9 y 3.14); pensado para un rootfs Debian ARM64 mínimo |
| Red | Sin llamadas de red, sin demonios, sin hilos en segundo plano |
| Estado del sistema | La inspección en tiempo de ejecución es de solo lectura. Las exportaciones y el registro SQLite opcional escriben en rutas elegidas por el usuario. La CLI del puente genera planes y scripts en modo dry-run. |
| Códigos de salida | `0` pasa · `1` fallo de validación / auditoría (o hallazgos) · `2` error de CLI o de entrada |
| Salida | Tabla legible por defecto; `--json` imprime el informe sellado; `--out FILE` lo escribe de forma atómica |
| Errores de entrada | Los registros mal formados de instantáneas, trazas y flujos indican la línea de entrada. Las lecturas cortas del RNG devuelven `2`. Las fuentes de instantánea ausentes devuelven `1` con `--expect-isolated` y aparecen como evidencia incompleta en modo inventario. |
| Ayuda | `--help` en cada herramienta termina con ejemplos listos para copiar |

## Estructura del repositorio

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

## Alcance

El informe de aislamiento cubre el estado del host Linux. La auditoría del puente cubre el ruleset exportado o generado. Verificar el tráfico real requiere una captura en un banco de pruebas aislado.

Las comprobaciones de RNG y de tiempos evalúan las muestras proporcionadas. Un resultado favorable aporta evidencia de regresión para esas entradas. La validación de la fuente de entropía, las decisiones de aprovisionamiento de claves y una garantía de tiempo constante requieren evidencia adicional. Usa solo datos de prueba no secretos con `--seeds`.

La herramienta de flujos puntúa metadatos sin conexión para su revisión. Su modo `--bench` informa de una referencia en CPU en Python puro e identifica ese backend en la salida.

## Licencia

[MIT](LICENSE). Cada script lleva la cabecera `SPDX-License-Identifier: MIT`. MIT es compatible con GPL, así que las herramientas pueden incorporarse tanto a los repositorios GPL-3.0 de Flipper One como a los que usan MIT. Las contribuciones se aceptan con la misma licencia; firma cada commit (`git commit -s`, Developer Certificate of Origin 1.1).

# PQC Migration in Smart HVAC Systems

This repository contains the source code, experimental results, analysis scripts, and reproduction materials for the research paper:

**A Non-Invasive Cloud-Based Migration Strategy for Post-Quantum Cybersecurity in Smart HVAC Systems: Architecture, Implementation, and Empirical Evaluation**

## 1. Overview

This project evaluates a non-invasive, proxy-based approach for introducing post-quantum cryptography (PQC) into smart HVAC systems without modifying existing HVAC controllers, their firmware, or vendor cloud infrastructure.

The proxy uses:

- **Key encapsulation:** ML-KEM-768 (FIPS 203)
- **Digital signature:** ML-DSA-65 (FIPS 204)
- **Key derivation:** HKDF-SHA-256
- **Authenticated encryption:** AES-256-GCM

A classical X25519 + Ed25519 implementation is the performance baseline, and a hybrid X25519 + ML-KEM-768 handshake is also evaluated.

## 2. Quick Start

Full step-by-step instructions are in **`HowToRun.txt`**. In short, after installing the requirements (see section 5), from this folder:

```bash
python3 run_all.py --quick      # quick check that everything works (a few minutes; writes to *_quick/ folders)
python3 run_all.py              # the full run: regenerates every result (roughly 30 minutes on a Raspberry Pi 4B; an estimate)
```

Steps that need extra equipment (an MQTT broker, ProVerif, recorded ESP32 data) are skipped with a clear message when that equipment is missing; everything else still runs.

## 3. What Is Measured, and Where the Output Goes

Every step writes its complete console output to a text file in `results/`, plus the data files listed below. Figures go to `plots/`.

| Step | Command | What it does | Main output files in `results/` |
|---|---|---|---|
| Tests | `python3 run.py test` | PQC, classical and hybrid handshake integration tests | `test.txt` |
| Operations | `python3 run.py benchmark operations` | Latency of keygen / encapsulation / decapsulation / sign / verify for all ML-KEM and ML-DSA levels, plus classical baseline | `operation_benchmarks.json`, `.csv`, `benchmark_operations.txt` |
| End-to-end | `python3 run.py benchmark e2e` | Full handshake (Steps 1-6) and command encrypt/decrypt, PQC vs classical | `e2e_benchmarks.json` |
| Network | `python3 run.py benchmark network` | Handshake under simulated network round-trip times | `network_benchmarks.json` |
| Stress | `python3 run.py benchmark stress` | Sequential throughput, concurrent sessions (1-32 threads, repeated), memory growth, theoretical cloud extrapolation | `stress_benchmarks.json` |
| Side channel | `python3 run.py analysis sidechannel` | Memory forensics, MITM simulation, nonce collisions, timing variability, TVLA fixed-vs-random test | `sidechannel_analysis.json` |
| Hybrid | `python3 run.py benchmark hybrid` | X25519 vs ML-KEM-768 vs hybrid: latency and handshake size | `hybrid_benchmarks.json` |
| GIL check | `python3 run.py benchmark gil` | Whether liboqs-python releases the Python GIL | `gil_check.json` |
| MQTT / TLS 1.3 | `python3 run.py benchmark mqtt` | Real command/response round trip proxy - TLS 1.3 broker - simulated HVAC device (needs a broker) | `mqtt_benchmarks.json` |
| Formal model | `python3 run.py analysis proverif` | ProVerif analysis of the handshake (needs ProVerif) | `proverif_output.txt` |
| ESP32-S3 | `python3 run.py analysis esp32` | Parses the recorded ESP32-S3 ML-KEM-768 measurements | `esp32_results.json` |
| Tables | `python3 run.py output tables` | LaTeX tables from all results | `latex_tables.tex` |
| Plots | `python3 run.py output plots` | Figures from all results | `plots/*.png` |

A summary of every step (OK / SKIPPED / FAILED and its duration) is written to `results/run_summary.txt`.

## 4. Repository Structure

| Directory / File | Description |
|---|---|
| `run_all.py` | One command that runs and regenerates everything |
| `run.py` | Runs a single step (see section 3) |
| `core/` | Cryptographic implementations (PQC proxy, classical baseline, hybrid), timers, memory metrics, statistics |
| `benchmarks/` | Operation, end-to-end, network, stress, hybrid, GIL and MQTT benchmarks |
| `analysis/` | Side-channel analysis, ESP32-S3 analysis, ProVerif runner, plotting |
| `output/` | LaTeX table generation |
| `infra/` | Configuration (`config.py`), logging, result storage |
| `tests/` | Integration tests |
| `mqtt/` | Mosquitto configuration, certificate script, and the simulated HVAC device |
| `esp32/` | ML-KEM-768 sketch for the ESP32-S3 (`mlkem_esp32/`) and the recorded board measurements (`measurements/`) |
| `formal/` | ProVerif model of the handshake |
| `results/`, `plots/`, `logs/` | Generated results, figures, and logs |
| `archive/` | Earlier results and plots. `run_all.py` copies the previous `results/` and `plots/` here before a full run. |
| `requirements.txt` | Python packages |
| `HowToRun.txt` | Step-by-step instructions |

## 5. Requirements

- **Hardware used in the paper:** Raspberry Pi 4B (4 GB) with 64-bit Linux; an ESP32-S3 development board for the device-side measurements.
- **Python:** 3.10 or newer (the paper used 3.13.5).
- **liboqs:** the Open Quantum Safe C library, built from source (the paper used 0.16.0-rc1; the project was re-tested with 0.16.0). It is not a pip package; `HowToRun.txt` shows how to build it.
- **Python packages:** `pip install -r requirements.txt` (liboqs-python, cryptography, numpy, matplotlib, psutil, paho-mqtt).
- **Optional:** Mosquitto and a second computer on the same network (MQTT experiment), Arduino IDE (ESP32), ProVerif (formal model).

## 6. Main Parameters

All parameters are in `infra/config.py`.

| Parameter | Value |
|---|---:|
| Warm-up runs | 50 |
| Measured runs | 500 |
| Inter-run delay | 10 ms |
| Simulated network RTTs | 0, 20, 50, 100, 250 ms |
| Sequential stress sessions | 500 |
| Concurrency levels | 1, 2, 4, 8, 16, 32 threads |
| Sessions per worker thread / repeats | 50 / 5 |
| TVLA samples per group | 100,000 |
| Nonce collision samples | 10,000 |

## 7. Reproducibility Notes

- For comparable timings use the same kind of hardware, a fixed CPU frequency (see `HowToRun.txt`, Part 2), the same library versions, and an otherwise idle machine.
- The network-latency benchmark uses simulated delays. The MQTT experiment uses a real TLS 1.3 connection to a Mosquitto broker that you run yourself; it is a representative cloud-side endpoint, not a commercial vendor cloud, and the mobile-app-to-proxy hop stays in-process.
- The ESP32-S3 sketch must be flashed and its Serial Monitor output saved by hand (`HowToRun.txt`, Part 4). The AES-128 and ECDH-P256 timings in `esp32/measurements/` come from an earlier run of a separate mbedTLS sketch that is not part of this repository.
- Timing tests (TVLA, timing variability) cover timing side channels only, not power or electromagnetic ones.

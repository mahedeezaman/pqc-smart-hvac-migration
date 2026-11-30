"""
Central configuration - all constants live here.
Change anything benchmark-related in this one file only.
"""
import os
from pathlib import Path

# -- Mode ----------------------------------------------------------------------
# QUICK mode (PQC_QUICK=1, set by `python3 run_all.py --quick`) shrinks every sample
# size so the whole pipeline finishes in a few minutes. It writes to results_quick/,
# plots_quick/ and logs_quick/, so real results are never touched. Quick-mode numbers
# only prove that the installation works - never use them in a paper.
QUICK = os.environ.get("PQC_QUICK") == "1"

# -- Paths ---------------------------------------------------------------------
ROOT_DIR    = Path(__file__).parent.parent
_SUFFIX     = "_quick" if QUICK else ""
RESULTS_DIR = ROOT_DIR / f"results{_SUFFIX}"
PLOTS_DIR   = ROOT_DIR / f"plots{_SUFFIX}"
LOGS_DIR    = ROOT_DIR / f"logs{_SUFFIX}"
ESP32_DATA_DIR = ROOT_DIR / "esp32" / "measurements"   # recorded ESP32 serial output (inputs)

for _d in [RESULTS_DIR, PLOTS_DIR, LOGS_DIR]:
    _d.mkdir(parents=True, exist_ok=True)

# -- Benchmark parameters ------------------------------------------------------
WARMUP_RUNS         = 50
MEASURED_RUNS       = 500
SLEEP_BETWEEN_MS    = 10        # ms sleep between individual runs
TEMP_THRESHOLD_C    = 72.0      # abort if Pi exceeds this

# -- Crypto algorithm configurations -------------------------------------------
KEM_CONFIGS = [
    ("ML-KEM-512",  "ML-DSA-44"),
    ("ML-KEM-768",  "ML-DSA-65"),   # <- proposed configuration
    ("ML-KEM-1024", "ML-DSA-87"),
]
PRIMARY_KEM = "ML-KEM-768"
PRIMARY_SIG = "ML-DSA-65"
HKDF_INFO  = b"HVAC-PQC-Proxy-AES256GCM-v1"
NONCE_SIZE = 12   # bytes - 96-bit GCM nonce

# -- Network simulation RTTs ---------------------------------------------------
NETWORK_RTTS_MS = [0, 20, 50, 100, 250]

# -- Stress test defaults ------------------------------------------------------
STRESS_THREAD_COUNTS  = [1, 2, 4, 8, 16, 32]
STRESS_SESSIONS_TOTAL = 500     # sequential throughput test
STRESS_CONCURRENT     = 32      # peak concurrent sessions test
STRESS_SESSIONS_PER_WORKER = 50   # sessions each worker thread runs per repeat
STRESS_REPEATS             = 5    # repeats per concurrency level (stability)

# -- GIL check -----------------------------------------------------------------
GIL_THREADS   = 4
GIL_TOTAL_OPS = 4000

# -- Side-channel test parameters ----------------------------------------------
SC_TIMING_SAMPLES  = 50_000
SC_NONCE_COUNT     = 10_000
SC_VARIANT_SAMPLES = 5000
SC_TVLA_SAMPLES    = 100_000    # per group (fixed / random)

# -- Quick-mode overrides ------------------------------------------------------
if QUICK:
    WARMUP_RUNS, MEASURED_RUNS, SLEEP_BETWEEN_MS = 3, 20, 0
    NETWORK_RTTS_MS = [0, 20]
    STRESS_SESSIONS_TOTAL, STRESS_SESSIONS_PER_WORKER, STRESS_REPEATS = 50, 3, 2
    GIL_TOTAL_OPS = 400
    SC_TIMING_SAMPLES, SC_NONCE_COUNT, SC_VARIANT_SAMPLES, SC_TVLA_SAMPLES = 500, 500, 200, 2000

# -- Plot style ----------------------------------------------------------------
PLOT_COLORS = ["#2196F3", "#4CAF50", "#FF9800", "#F44336"]
PLOT_DPI    = 300

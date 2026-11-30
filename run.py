"""
HVAC PQC Benchmark Suite - command-line interface
==================================================
Run everything with ONE command:   python3 run_all.py        (see HowToRun.txt)

Single pieces (all run from this folder):
  python3 run.py test                        # integration tests
  python3 run.py benchmark operations        # individual operation latency
  python3 run.py benchmark e2e               # end-to-end handshake (PQC vs classical)
  python3 run.py benchmark network           # handshake under simulated network RTT
  python3 run.py benchmark stress            # throughput, concurrency, memory
  python3 run.py benchmark stress --threads 32 --sessions 500
  python3 run.py benchmark hybrid            # X25519 vs ML-KEM-768 vs hybrid handshake
  python3 run.py benchmark gil               # does liboqs release the Python GIL?
  python3 run.py benchmark mqtt              # proxy <-> TLS 1.3 MQTT broker (needs MQTT_HOST)
  python3 run.py analysis sidechannel        # security validation + TVLA timing test
  python3 run.py analysis esp32              # parse recorded ESP32-S3 measurements
  python3 run.py analysis proverif           # formal model (needs ProVerif installed)
  python3 run.py output tables               # LaTeX tables  -> results/latex_tables.tex
  python3 run.py output plots                # figures       -> plots/

Exit code 3 means "skipped because an optional requirement is missing" (not an error).
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

EXIT_SKIPPED = 3


class _Tee:
    """Copy everything printed to the screen into a text file as well."""
    def __init__(self, stream, file):
        self._stream, self._file = stream, file

    def write(self, text):
        self._stream.write(text)
        self._file.write(text)
        return len(text)

    def flush(self):
        self._stream.flush()
        self._file.flush()

    def __getattr__(self, name):
        return getattr(self._stream, name)


def _run_and_save_text(label: str, func):
    """Run func() and save its complete console output to results/<label>.txt."""
    from infra.config import RESULTS_DIR
    with open(RESULTS_DIR / f"{label}.txt", "w") as f:
        old_out, old_err = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = _Tee(old_out, f), _Tee(old_err, f)
        try:
            func()
        finally:
            sys.stdout, sys.stderr = old_out, old_err


def header(msg):
    print(f"\n{'=' * 60}\n  {msg}\n{'=' * 60}")


def run_tests():
    header("INTEGRATION TESTS")
    from tests.test_pqc_handshake import test_full_handshake
    from tests.test_ecdh_baseline import test_ecdh_baseline
    from tests.test_hybrid_handshake import test_hybrid_handshake
    test_full_handshake()
    test_ecdh_baseline()
    test_hybrid_handshake()
    print("\n  OK  All integration tests passed.")


def run_benchmark(name: str, args: list):
    if name == "operations":
        header("OPERATION BENCHMARKS")
        from benchmarks.operations import OperationsBenchmark
        OperationsBenchmark().execute()
    elif name == "e2e":
        header("END-TO-END HANDSHAKE BENCHMARK")
        from benchmarks.e2e import E2EBenchmark
        E2EBenchmark().execute()
    elif name == "network":
        header("NETWORK LATENCY BENCHMARK")
        from benchmarks.network import NetworkBenchmark
        NetworkBenchmark().execute()
    elif name == "stress":
        header("STRESS TEST")
        if "--threads" in args:
            from infra import config
            config.STRESS_CONCURRENT = int(args[args.index("--threads") + 1])
            config.STRESS_THREAD_COUNTS = list(range(1, config.STRESS_CONCURRENT + 1,
                                                      max(1, config.STRESS_CONCURRENT // 6)))
        if "--sessions" in args:
            from infra import config
            config.STRESS_SESSIONS_TOTAL = int(args[args.index("--sessions") + 1])
        from benchmarks.stress import StressBenchmark
        StressBenchmark().execute()
    elif name == "hybrid":
        header("HYBRID X25519 + ML-KEM-768 BENCHMARK")
        from benchmarks.hybrid import HybridBenchmark
        HybridBenchmark().execute()
    elif name == "gil":
        header("GIL CHECK")
        from benchmarks.gil import GILBenchmark
        GILBenchmark().execute()
    elif name == "mqtt":
        header("PROXY <-> TLS 1.3 MQTT BROKER BENCHMARK")
        if "MQTT_HOST" not in os.environ:
            print("  SKIPPED: set MQTT_HOST to the broker's IP address "
                  "(see HowToRun.txt, Part 4).")
            sys.exit(EXIT_SKIPPED)
        from benchmarks.mqtt_e2e import MQTTBenchmark
        MQTTBenchmark().execute()
    else:
        print(f"Unknown benchmark: {name}")
        print("Available: operations, e2e, network, stress, hybrid, gil, mqtt")
        sys.exit(1)


def run_analysis(name: str):
    if name == "sidechannel":
        header("SIDE-CHANNEL ANALYSIS")
        from analysis.sidechannel import run_sidechannel_analysis
        run_sidechannel_analysis()
    elif name == "esp32":
        header("ESP32-S3 MEASUREMENTS")
        from analysis.esp32 import analyze_esp32_results
        result = analyze_esp32_results()
        if not result.get("available"):
            print(f"  SKIPPED: {result.get('reason')}")
            sys.exit(EXIT_SKIPPED)
        print(f"\n  {result['interpretation']}")
    elif name == "proverif":
        header("FORMAL MODEL (PROVERIF)")
        from analysis.formal import run_proverif
        result = run_proverif()
        if not result.get("available"):
            print(f"  SKIPPED: {result.get('reason')}")
            sys.exit(EXIT_SKIPPED)
        print(result["output"])
        print("\n  RESULT LINES:")
        for line in result["results"]:
            print("  " + line)
        if result["returncode"] != 0:
            print("\n  ProVerif reported an error (see the output above).")
            sys.exit(1)
    else:
        print(f"Unknown analysis: {name}")
        print("Available: sidechannel, esp32, proverif")
        sys.exit(1)


def run_output(name: str):
    if name == "plots":
        header("GENERATING PLOTS")
        from analysis.plots import generate_all_plots
        generate_all_plots()
    elif name == "tables":
        header("GENERATING LATEX TABLES")
        from output.tables import generate_all_tables
        generate_all_tables()
    else:
        print(f"Unknown output: {name}")
        print("Available: plots, tables")
        sys.exit(1)


def main():
    args = sys.argv[1:]
    if not args or args[0] == "all":
        import run_all
        sys.exit(run_all.main(args[1:]))
    elif args[0] == "test":
        _run_and_save_text("test", run_tests)
    elif args[0] in ("benchmark", "analysis", "output"):
        if len(args) < 2:
            print(f"Usage: python3 run.py {args[0]} <name>")
            sys.exit(1)
        label = f"{args[0]}_{args[1]}"
        if args[0] == "benchmark":
            _run_and_save_text(label, lambda: run_benchmark(args[1], args[2:]))
        elif args[0] == "analysis":
            _run_and_save_text(label, lambda: run_analysis(args[1]))
        else:
            _run_and_save_text(label, lambda: run_output(args[1]))
    else:
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()

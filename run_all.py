#!/usr/bin/env python3
"""
Run the complete project with ONE command and regenerate every result.

    python3 run_all.py                          full run  (roughly 30 minutes on a Raspberry Pi 4B)
    python3 run_all.py --quick                  quick smoke test; writes to *_quick/ folders
    python3 run_all.py --mqtt-host 192.168.2.44 also run the MQTT/TLS 1.3 experiment (needs a broker)

Steps that need extra hardware or software (MQTT broker, ProVerif, ESP32 data) are
SKIPPED with a clear message when that requirement is missing; everything else still runs.
Before a full run, the previous results/ and plots/ are copied to archive/<timestamp>/.
"""
import argparse
import datetime
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).parent
EXIT_SKIPPED = 3          # run.py exits with 3 when an optional requirement is missing
HOT_C, COOL_C = 65.0, 55.0


def parse_args(argv):
    p = argparse.ArgumentParser(description="Run the whole project with one command.")
    p.add_argument("--quick", action="store_true",
                   help="small sample sizes; writes to results_quick/ plots_quick/ logs_quick/")
    p.add_argument("--mqtt-host", metavar="IP",
                   help="IP address of the MQTT broker (enables the MQTT/TLS 1.3 step)")
    return p.parse_args(argv)


def wait_until_cool(log):
    """Pi only: pause between steps if the CPU is hot (benchmarks abort above 72 C)."""
    from core.metrics.memory import get_temperature
    temp = get_temperature()
    if temp < HOT_C:
        return
    log(f"  CPU is {temp:.0f} C - waiting for it to cool below {COOL_C:.0f} C ...")
    deadline = time.time() + 20 * 60
    while temp > COOL_C and time.time() < deadline:
        time.sleep(20)
        temp = get_temperature()


def check_environment(log):
    gov = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    freq = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
    if gov.exists():
        governor = gov.read_text().strip()
        mhz = int(freq.read_text()) / 1000 if freq.exists() else 0
        log(f"  CPU governor: {governor}, current frequency: {mhz:.0f} MHz")
        if governor != "performance":
            log("  WARNING: for comparable timings set the governor first (HowToRun.txt, Part 2):\n"
                "           echo performance | sudo tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor")
    else:
        log("  (no CPU-frequency information on this machine - fine for a test run)")


def clear_outputs(results_dir, plots_dir, quick, log):
    """Copy old results/plots to archive/<timestamp>/ (full runs only), then empty the folders."""
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    for folder, name in ((results_dir, "results"), (plots_dir, "plots")):
        files = [f for f in folder.iterdir() if f.is_file()]
        if files and not quick:
            dest = ROOT / "archive" / stamp / name
            dest.mkdir(parents=True, exist_ok=True)
            for f in files:
                shutil.copy2(f, dest / f.name)
            log(f"  Archived {len(files)} old {name} files to archive/{stamp}/{name}/")
        for f in files:
            f.unlink()


def build_steps():
    py = sys.executable
    pin = []                                   # pin the timing test to one core when possible
    if shutil.which("taskset") and (os.cpu_count() or 1) >= 4:
        pin = ["taskset", "-c", "3"]
    run = lambda *a: [py, "run.py", *a]
    return [
        ("Integration tests",            run("test")),
        ("Operation benchmarks",         run("benchmark", "operations")),
        ("End-to-end handshake",         run("benchmark", "e2e")),
        ("Network latency (simulated)",  run("benchmark", "network")),
        ("Stress / concurrency",         run("benchmark", "stress")),
        ("Side-channel + TVLA",          pin + run("analysis", "sidechannel")),
        ("Hybrid X25519 + ML-KEM-768",   run("benchmark", "hybrid")),
        ("GIL check",                    run("benchmark", "gil")),
        ("MQTT / TLS 1.3 broker",        run("benchmark", "mqtt")),
        ("ProVerif formal model",        run("analysis", "proverif")),
        ("ESP32-S3 measurements",        run("analysis", "esp32")),
        ("LaTeX tables",                 run("output", "tables")),
        ("Plots",                        run("output", "plots")),
    ]


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.quick:
        os.environ["PQC_QUICK"] = "1"
    if args.mqtt_host:
        os.environ["MQTT_HOST"] = args.mqtt_host
    os.environ["PYTHONUNBUFFERED"] = "1"
    sys.path.insert(0, str(ROOT))
    from infra.config import RESULTS_DIR, PLOTS_DIR, LOGS_DIR

    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    log_file = open(LOGS_DIR / f"run_all_{stamp}.log", "w")

    def log(msg=""):
        print(msg, flush=True)
        log_file.write(msg + "\n")
        log_file.flush()

    mode = "QUICK test run" if args.quick else "FULL run"
    log("=" * 64)
    log(f"  HVAC PQC - {mode}")
    log("=" * 64)
    check_environment(log)
    clear_outputs(RESULTS_DIR, PLOTS_DIR, args.quick, log)

    summary = []
    t_start = time.time()
    for label, cmd in build_steps():
        log("\n" + "-" * 64)
        log(f"  STEP: {label}")
        log("-" * 64)
        wait_until_cool(log)
        t0 = time.time()
        proc = subprocess.Popen(cmd, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, env=os.environ.copy())
        for line in proc.stdout:
            log(line.rstrip())
        code = proc.wait()
        status = "OK" if code == 0 else "SKIPPED" if code == EXIT_SKIPPED else "FAILED"
        summary.append((label, status, time.time() - t0))

    log("\n" + "=" * 64)
    log("  SUMMARY")
    log("=" * 64)
    for label, status, secs in summary:
        log(f"  {status:<8} {label:<32} {secs:7.1f} s")
    failed = [s for s in summary if s[1] == "FAILED"]
    skipped = [s for s in summary if s[1] == "SKIPPED"]
    log(f"\n  Total time: {(time.time() - t_start) / 60:.1f} minutes")
    log(f"  Results : {RESULTS_DIR}")
    log(f"  Plots   : {PLOTS_DIR}")
    log(f"  Log     : {log_file.name}")
    if skipped:
        log("\n  Skipped steps need extra setup (see HowToRun.txt, Part 4): "
            + ", ".join(s[0] for s in skipped))
    if failed:
        log("\n  FAILED steps: " + ", ".join(s[0] for s in failed)
            + "\n  Scroll up to that step for the error message.")
    if args.quick:
        log("\n  Quick-mode numbers are only a smoke test - do not use them in a paper.")
    lines = [f"{mode} finished {datetime.datetime.now():%Y-%m-%d %H:%M:%S}",
             f"Total time: {(time.time() - t_start) / 60:.1f} minutes", ""]
    lines += [f"{status:<8} {label:<32} {secs:7.1f} s" for label, status, secs in summary]
    (RESULTS_DIR / "run_summary.txt").write_text("\n".join(lines) + "\n")
    log_file.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

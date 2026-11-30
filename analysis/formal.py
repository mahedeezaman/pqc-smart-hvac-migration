"""Run the ProVerif model of the handshake (formal/hvac_pqc.pv) if ProVerif is installed."""
import shutil
import subprocess

from infra.config import RESULTS_DIR, ROOT_DIR


def run_proverif() -> dict:
    exe = shutil.which("proverif")
    if exe is None:
        return {"available": False,
                "reason": "ProVerif is not installed (install it, then rerun; see HowToRun.txt, Part 4)."}
    proc = subprocess.run([exe, str(ROOT_DIR / "formal" / "hvac_pqc.pv")],
                          capture_output=True, text=True, timeout=900)
    output = proc.stdout + proc.stderr
    (RESULTS_DIR / "proverif_output.txt").write_text(output)
    return {"available": True, "returncode": proc.returncode, "output": output,
            "results": [line for line in output.splitlines() if line.startswith("RESULT")]}

"""
ESP32-S3 measurements.

Inputs (recorded from the physical board, in esp32/measurements/):
  esp32_mlkem_serial.txt   Serial Monitor output of esp32/mlkem_esp32/mlkem_esp32.ino
  esp32_classical.json     AES-128 and ECDH-P256 timings from an earlier mbedTLS run
Output: results/esp32_results.json
"""
import json
import re

from infra.config import ESP32_DATA_DIR
from infra.logger import get_logger
from infra.storage import save_json

logger = get_logger("esp32_analysis")

_OPS = ("keygen", "encap", "decap")


def _last(pattern: str, text: str):
    found = re.findall(pattern, text)
    return found[-1] if found else None


def parse_mlkem_serial(text: str) -> dict:
    """Parse the Serial Monitor text printed by mlkem_esp32.ino. Raises ValueError if incomplete."""
    chip = _last(r"Chip:\s*(\S+)\s+CPU\s+(\d+)\s*MHz", text)
    sizes = _last(r"pk=(\d+)\s+sk=(\d+)\s+ct=(\d+)\s+ss=(\d+)", text)
    before = _last(r"Heap free before:\s*(\d+)\s*\(largest block\s*(\d+)\)", text)
    after = _last(r"Heap free after:\s*(\d+)\s*\|\s*min free heap ever:\s*(\d+)", text)
    match = _last(r"shared secrets match:\s*(YES|NO)", text)
    if not (chip and sizes and before and after and match):
        raise ValueError("serial output is incomplete (header, sizes, heap or match line missing)")
    out = {"chip": chip[0], "cpu_mhz": int(chip[1]),
           "sizes_bytes": dict(zip(("pk", "sk", "ct", "ss"), map(int, sizes))),
           "heap_free_before_bytes": int(before[0]), "largest_block_before_bytes": int(before[1]),
           "heap_free_after_bytes": int(after[0]), "min_free_heap_ever_bytes": int(after[1]),
           "shared_secrets_match": match == "YES"}
    for op in _OPS:
        stack = _last(rf"{op}\s*:\s*rc=(-?\d+)\s+peak stack\s+(\d+)\s+bytes", text)
        timing = _last(rf"{op}\s+mean\s+([\d.]+)\s*ms over\s+(\d+)\s+runs", text)
        if not (stack and timing):
            raise ValueError(f"missing stack or timing line for '{op}'")
        out[op] = {"return_code": int(stack[0]), "peak_stack_bytes": int(stack[1]),
                   "mean_ms": float(timing[0]), "runs": int(timing[1])}
    return out


def analyze_esp32_results() -> dict:
    serial_path = ESP32_DATA_DIR / "esp32_mlkem_serial.txt"
    if not serial_path.exists():
        return {"available": False,
                "reason": f"{serial_path} not found. Flash esp32/mlkem_esp32 and save the "
                          "Serial Monitor output there (HowToRun.txt, Part 4)."}
    try:
        mlkem = parse_mlkem_serial(serial_path.read_text())
    except ValueError as e:
        return {"available": False, "reason": f"could not parse {serial_path.name}: {e}"}

    classical = {}
    classical_path = ESP32_DATA_DIR / "esp32_classical.json"
    if classical_path.exists():
        c = json.loads(classical_path.read_text())
        classical = {"aes128_mean_ms": c.get("aes128_mean_ms"),
                     "ecdh_p256_keygen_mean_ms": c.get("ecdh_keygen_mean_ms"),
                     "note": "mbedTLS (software ECDH) on the same board, from an earlier run."}

    sizes = mlkem["sizes_bytes"]
    buffers = sizes["pk"] + sizes["sk"] + sizes["ct"] + 2 * sizes["ss"]
    peak_stack = max(mlkem[op]["peak_stack_bytes"] for op in _OPS)
    result = {
        "available": True,
        "implementation": "PQClean ml-kem-768/clean (FIPS 203), plain C",
        "mlkem768": mlkem,
        "classical": classical,
        "peak_stack_bytes": peak_stack,
        "key_buffers_bytes": buffers,
        "working_memory_estimate_bytes": peak_stack + buffers,
        "interpretation": (
            f"ML-KEM-768 ran on the {mlkem['chip']} at {mlkem['cpu_mhz']} MHz: key generation "
            f"{mlkem['keygen']['mean_ms']:.1f} ms, encapsulation {mlkem['encap']['mean_ms']:.1f} ms, "
            f"decapsulation {mlkem['decap']['mean_ms']:.1f} ms; peak stack "
            f"{peak_stack / 1024:.1f} KB (+{buffers / 1024:.1f} KB of key/ciphertext buffers) "
            f"against {mlkem['heap_free_before_bytes'] / 1024:.0f} KB of free heap; "
            f"shared secrets match: {mlkem['shared_secrets_match']}."),
    }
    save_json("esp32_results.json", result)
    logger.info(result["interpretation"])
    return result

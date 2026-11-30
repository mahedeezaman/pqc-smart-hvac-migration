"""
Side-channel and security-validation tests on the PQC proxy (timing only):
  1. Memory forensics   - session-key buffer is zeroed in place after end_session()
  2. MITM simulation    - ML-DSA-65 blocks a substituted ML-KEM public key
  3. Nonce collision    - 96-bit GCM nonces do not collide
  4. Timing CV%          - descriptive comparison against an AES-256-GCM baseline
  5. TVLA fixed-vs-random - Welch's t-test on ML-KEM-768 decapsulation timing
"""
import os
import gc
import ctypes
import time
import statistics

import oqs
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from infra.logger import get_logger
from infra.storage import save_json
from core.crypto.pqc_proxy import PQCProxy, MobileAppSimulator
from core.metrics.timer import now_ns, ns_to_ms
from infra.config import (SC_NONCE_COUNT, SC_VARIANT_SAMPLES, PRIMARY_KEM)

try:
    from infra.config import SC_TVLA_SAMPLES
except ImportError:
    SC_TVLA_SAMPLES = 2000

logger = get_logger("sidechannel")


def test_memory_forensics() -> dict:
    """Verifies IN-PLACE zeroization of the proxy's session_key buffer,
    by inspecting the exact memory address of that buffer before/after
    end_session(), holding our own reference so the object can't be
    deallocated before we read it."""
    logger.info("TEST 1: Memory forensics (in-place zeroization check)")
    proxy  = PQCProxy()
    client = MobileAppSimulator(proxy.dsa_public_key)
    nonce  = client.initiate_session()
    hs     = proxy.run_handshake(nonce)
    pub    = hs["kem_public_key"]
    client._kem_public_key_received = pub
    ct, _, _ = client.encapsulate(pub)
    decap = proxy.decapsulate(ct)
    client.verify_and_derive(ct, decap["signature"])

    key_len = len(proxy.session_key)
    keep_alive = proxy.session_key
    buf_view    = (ctypes.c_char * key_len).from_buffer(keep_alive)
    key_address = ctypes.addressof(buf_view)
    del buf_view

    proxy.end_session()

    found_nonzero = False
    method = "direct_address"
    detail = f"Inspected {key_len} bytes at proxy's internal buffer address post-zeroization"

    try:
        with open("/proc/self/mem", "rb", 0) as mem_f:
            mem_f.seek(key_address)
            post_bytes = mem_f.read(key_len)
        found_nonzero = any(b != 0 for b in post_bytes)
    except (PermissionError, OSError):
        method = "direct_object_read"
        detail = "/proc/self/mem inaccessible — read the zeroed bytearray object directly"
        found_nonzero = any(b != 0 for b in keep_alive)

    del keep_alive
    del proxy, client, decap, ct
    gc.collect()

    passed = not found_nonzero
    logger.info(f"  Method: {method} | Nonzero bytes remaining: {found_nonzero} | "
                f"{'PASS' if passed else 'FAIL'}")
    return {
        "test": "Memory Forensics", "session_key_length": key_len,
        "scan_method": method, "scan_detail": detail,
        "key_found_after_end": found_nonzero, "passed": passed,
        "interpretation": (
            "Session key buffer verified zeroed in place after end_session()."
            if passed else
            "Session key buffer still contains nonzero bytes after end_session() — "
            "zeroization incomplete. Investigate end_session() implementation."
        ),
    }


def test_mitm_simulation() -> dict:
    """MITM simulation with clean attack isolation (fresh client instance)."""
    logger.info("TEST 2: MITM simulation (clean isolation)")
    proxy = PQCProxy()

    victim_client = MobileAppSimulator(proxy.dsa_public_key)
    nonce = victim_client.initiate_session()
    hs = proxy.run_handshake(nonce)
    real_pub = hs["kem_public_key"]

    attacker_kem = oqs.KeyEncapsulation(PRIMARY_KEM)
    attacker_pub = attacker_kem.generate_keypair()

    ct_to_attacker, ss_client, _ = victim_client.encapsulate(attacker_pub)
    ss_attacker = attacker_kem.decap_secret(ct_to_attacker)
    attacker_obtained_secret = (ss_client == ss_attacker)

    unrelated_ct, _ = oqs.KeyEncapsulation(PRIMARY_KEM).encap_secret(real_pub)
    proxy_decap = proxy.decapsulate(unrelated_ct)

    blocked, exc_type = False, ""
    try:
        victim_client.verify_and_derive(ct_to_attacker, proxy_decap["signature"])
    except Exception as e:
        blocked, exc_type = True, type(e).__name__

    logger.info(f"  Attacker obtained shared secret: {attacker_obtained_secret} | "
                f"Victim blocked forged completion: {blocked} ({exc_type})")
    return {
        "test": "MITM Attack Simulation",
        "attacker_obtained_secret": attacker_obtained_secret,
        "mitm_blocked_by_mldsa": blocked, "exception_raised": exc_type,
        "passed": attacker_obtained_secret and blocked,
        "interpretation": (
            f"Attacker successfully substituted their KEM key and recovered the shared "
            f"secret, but {exc_type} blocked the victim from accepting a session using "
            f"a signature the attacker could not forge over the substituted transcript. "
            f"MITM blocked by ML-DSA-65."
            if (attacker_obtained_secret and blocked) else
            "MITM simulation did not demonstrate the expected block — investigate."
        ),
    }


def test_nonce_collision(n: int = SC_NONCE_COUNT) -> dict:
    logger.info(f"TEST 3: Nonce collision — {n} nonces")
    nonces, found = set(), False
    for i in range(n):
        nonce = os.urandom(12).hex()
        if nonce in nonces:
            found = True; break
        nonces.add(nonce)

    theo = (n * (n - 1)) / (2 * (2 ** 96))
    logger.info(f"  {len(nonces)}/{n} unique | P(collision)={theo:.3e}")
    return {
        "test": "Nonce Collision Test", "nonces_generated": n,
        "nonce_size_bits": 96, "unique_nonces": len(nonces),
        "collision_found": found,
        "theoretical_probability": f"{theo:.3e}", "passed": not found,
        "interpretation": (
            f"No collisions in {n} nonces. P(collision)={theo:.3e} — negligible."
            if not found else "Collision detected — RNG issue."
        ),
    }


def _measure_cv(timings_ms: list) -> float:
    mean_t = statistics.mean(timings_ms)
    std_t  = statistics.stdev(timings_ms)
    return round((std_t / mean_t) * 100, 2)


def test_timing_baseline_relative(n: int = SC_VARIANT_SAMPLES) -> dict:
    """
    Measures timing CV% for the ARCHITECTURE's actual decapsulate() path
    (PQCProxy.decapsulate — ML-KEM decap + ML-DSA sign + HKDF derive, not
    raw liboqs decap_secret() alone) against AES-256-GCM as a same-run
    constant-time baseline (also part of this architecture — the cipher
    PQCProxy uses post-handshake). This tests what actually ships, not
    the underlying library in isolation.
    """
    logger.info(f"TEST 4: Timing CV% relative to AES-256-GCM baseline — "
                f"{n} samples, architecture path (PQCProxy.decapsulate)")

    aes_key = os.urandom(32)
    plaintext = os.urandom(64)
    aes_timings = []
    for _ in range(n):
        nonce = os.urandom(12)
        t0 = now_ns()
        AESGCM(aes_key).encrypt(nonce, plaintext, None)
        aes_timings.append(ns_to_ms(now_ns() - t0))
        time.sleep(0.005)
    aes_cv = _measure_cv(aes_timings)
    aes_mean = round(statistics.mean(aes_timings), 4)
    logger.info(f"  AES-256-GCM baseline: mean={aes_mean}ms, CV={aes_cv}%")

    # --- PQCProxy.decapsulate() — the actual architecture path, not raw liboqs ---
    decap_timings = []
    for _ in range(n):
        proxy  = PQCProxy()
        client = MobileAppSimulator(proxy.dsa_public_key)
        nonce  = client.initiate_session()
        hs     = proxy.run_handshake(nonce)
        pub    = hs["kem_public_key"]
        client._kem_public_key_received = pub
        ct, _, _ = client.encapsulate(pub)

        t0 = now_ns()
        proxy.decapsulate(ct)          # <- full architecture path: decap+sign+HKDF
        decap_timings.append(ns_to_ms(now_ns() - t0))

        proxy.end_session()
        time.sleep(0.005)

    decap_cv = _measure_cv(decap_timings)
    decap_mean = round(statistics.mean(decap_timings), 4)
    logger.info(f"  PQCProxy.decapsulate(): mean={decap_mean}ms, CV={decap_cv}% "
                f"({decap_cv-aes_cv:+.2f}pp vs baseline)")

    return {
        "test": "Timing CV% Relative to AES-256-GCM Baseline (Architecture Path)",
        "methodology": (
            "Measures PQCProxy.decapsulate() — the actual architecture operation "
            "(ML-KEM decapsulation + ML-DSA signing + HKDF derivation), not raw "
            "liboqs decap_secret() alone — against AES-256-GCM (also part of this "
            "architecture) as a same-run, same-hardware constant-time noise-floor "
            "reference."
        ),
        "n_per_operation": n,
        "aes_gcm_baseline": {"mean_ms": aes_mean, "cv_pct": aes_cv},
        "pqc_proxy_decapsulate": {
            "mean_ms": decap_mean,
            "cv_pct": decap_cv,
            "cv_relative_to_baseline_pp": round(decap_cv - aes_cv, 2),
        },
        "interpretation": (
            "CV% is reported relative to this environment's own measured noise "
            "floor (AES-256-GCM), and measured on the full architecture decapsulation "
            "path, not the underlying library in isolation. See TEST 5 (TVLA) for the "
            "rigorous leakage assessment on this same path."
        ),
    }


def _welch_t(a, b):
    ma, mb = statistics.mean(a), statistics.mean(b)
    va, vb = statistics.variance(a), statistics.variance(b)
    den = ((va / len(a)) + (vb / len(b))) ** 0.5
    return ((ma - mb) / den if den > 0 else 0.0), ma, mb


def test_tvla_fixed_random(n_per_group: int = SC_TVLA_SAMPLES) -> dict:
    """
    TEST 5: fixed-vs-random TVLA on ML-KEM-768 decapsulation.
    Design:
      * ONE ML-KEM keypair for both groups.
      * Fixed group  : the same valid ciphertext, every time.
      * Random group : a fresh valid ciphertext (encapsulated to the same public
                       key), all generated BEFORE timing starts.
      * Timed region : ONLY kem.decap_secret(ct)  (no signing, no HKDF).
      * Groups are interleaved in a random (seeded) order; GC disabled while timing.
      * Each ciphertext is read once (ct[::64] touches every cache line) BEFORE its timer
        starts, so memory-cache effects are identical for both groups. Without this, the
        100,000 scattered random ciphertexts are slightly slower to load than the single
        fixed one, which looks like a timing difference but is not secret-dependent.
    Run pinned to one core:  taskset -c 3 python3 run.py analysis sidechannel
    """
    import random
    logger.info(f"TEST 5: TVLA fixed-vs-random, one keypair, decap_secret only "
                f"- {n_per_group} samples per group")
    kem = oqs.KeyEncapsulation(PRIMARY_KEM)
    pub = kem.generate_keypair()
    with oqs.KeyEncapsulation(PRIMARY_KEM) as enc:
        ct_fixed, _ = enc.encap_secret(pub)
        random_cts = [enc.encap_secret(pub)[0] for _ in range(n_per_group)]

    labels = [0] * n_per_group + [1] * n_per_group
    random.Random(12345).shuffle(labels)
    fixed, rand = [], []
    ri = 0
    for _ in range(2000):                      # warm-up, discarded
        kem.decap_secret(ct_fixed)
    gc.collect(); gc.disable()
    try:
        for lab in labels:
            if lab == 0:
                ct_fixed[::64]                   # read every cache line first (see docstring)
                t0 = now_ns(); kem.decap_secret(ct_fixed); fixed.append(now_ns() - t0)
            else:
                ct = random_cts[ri]; ri += 1
                ct[::64]
                t0 = now_ns(); kem.decap_secret(ct); rand.append(now_ns() - t0)
    finally:
        gc.enable()

    t_raw, mf, mr = _welch_t(fixed, rand)
    # Supplementary: crop the slowest 1% of the pooled samples (OS-noise outliers).
    cut = sorted(fixed + rand)[int(0.99 * (len(fixed) + len(rand)))]
    t_crop, _, _ = _welch_t([x for x in fixed if x <= cut], [x for x in rand if x <= cut])
    threshold = 4.5
    passed = abs(t_raw) <= threshold
    try:
        cpus = sorted(os.sched_getaffinity(0))
    except Exception:
        cpus = None
    logger.info(f"  t(raw) = {t_raw:.3f} | t(cropped p99) = {t_crop:.3f} | "
                f"{'PASS' if passed else 'EXCEEDS THRESHOLD'}")
    return {
        "test": "TVLA Fixed-vs-Random (ML-KEM-768 decap_secret, single keypair)",
        "method": "Welch's t-test, Goodwill et al. 2011",
        "channel": "timing only - not power/EM",
        "n_fixed": len(fixed), "n_random": len(rand),
        "t_statistic": round(t_raw, 4), "t_statistic_cropped_p99": round(t_crop, 4),
        "threshold": threshold, "passed": passed,
        "fixed_mean_ms": round(ns_to_ms(mf), 4), "random_mean_ms": round(ns_to_ms(mr), 4),
        "fixed_median_ms": round(ns_to_ms(statistics.median(fixed)), 4),
        "random_median_ms": round(ns_to_ms(statistics.median(rand)), 4),
        "cpu_affinity": cpus,
        "interpretation": (
            f"|t|={abs(t_raw):.3f} <= {threshold}: no timing difference detected between "
            "fixed and random ciphertexts under these conditions."
            if passed else
            f"|t|={abs(t_raw):.3f} > {threshold}: fixed and random timings are statistically "
            "distinguishable. Re-run pinned (taskset) with minimal background load before "
            "drawing conclusions; OS noise can also produce this."
        ),
    }


def run_sidechannel_analysis() -> dict:
    logger.info("=" * 60)
    logger.info("SIDE-CHANNEL ANALYSIS")
    logger.info("=" * 60)

    results = {
        "memory_forensics"        : test_memory_forensics(),
        "mitm_simulation"         : test_mitm_simulation(),
        "nonce_collision"         : test_nonce_collision(),
        "timing_baseline_relative": test_timing_baseline_relative(),
        "tvla_fixed_random"       : test_tvla_fixed_random(),
    }

    save_json("sidechannel_analysis.json", results)

    # timing_baseline_relative is descriptive, not pass/fail — exclude from the count
    scored = {k: v for k, v in results.items() if k != "timing_baseline_relative"}
    passed = sum(1 for r in scored.values() if r.get("passed"))
    logger.info(f"\n{passed}/{len(scored)} pass/fail tests passed. "
                f"(timing_baseline_relative is descriptive, reported separately.)")
    return results

"""
GIL check: do liboqs-python calls release Python's Global Interpreter Lock?

Method: run the same total number of operations (a) in one thread and (b) split
across T threads, each thread with its OWN liboqs object. A speed-up close to T
(on a machine with at least T cores) means the GIL is released during the native
call; a speed-up close to 1 means it is not. A pure-Python loop is the control
(expected speed-up about 1).
"""
import os
import threading
import time

import oqs

from benchmarks.base import BaseBenchmark
from infra.config import GIL_THREADS, GIL_TOTAL_OPS, PRIMARY_KEM, PRIMARY_SIG


def _split_time(factory, n_threads: int, total: int) -> float:
    per = total // n_threads
    fns = [factory() for _ in range(n_threads)]          # per-thread state, built before timing
    barrier = threading.Barrier(n_threads + 1)

    def run(fn):
        barrier.wait()
        for _ in range(per):
            fn()

    threads = [threading.Thread(target=run, args=(f,)) for f in fns]
    for t in threads:
        t.start()
    barrier.wait()
    t0 = time.perf_counter()
    for t in threads:
        t.join()
    return time.perf_counter() - t0


def _decap_factory():
    kem = oqs.KeyEncapsulation(PRIMARY_KEM)
    pub = kem.generate_keypair()
    with oqs.KeyEncapsulation(PRIMARY_KEM) as enc:
        ct, _ = enc.encap_secret(pub)
    return lambda: kem.decap_secret(ct)


def _sign_factory():
    signer = oqs.Signature(PRIMARY_SIG)
    signer.generate_keypair()
    message = os.urandom(64)
    return lambda: signer.sign(message)


def _python_factory():
    def work():
        x = 0
        for i in range(3000):
            x += i * i
    return work


class GILBenchmark(BaseBenchmark):
    def __init__(self):
        super().__init__("gil_benchmark")

    def run(self) -> dict:
        T, N = GIL_THREADS, GIL_TOTAL_OPS
        out = {"threads": T, "total_ops": N, "cpu_count": os.cpu_count(),
               "note": (f"Speed-up close to {T} (with at least {T} cores) = GIL released "
                        "during the native call; close to 1 = not released.")}
        for name, factory in [("ml_kem_768_decap", _decap_factory),
                              ("ml_dsa_65_sign", _sign_factory),
                              ("pure_python_control", _python_factory)]:
            factory()()                                   # warm-up
            t1 = min(_split_time(factory, 1, N) for _ in range(3))
            tT = min(_split_time(factory, T, N) for _ in range(3))
            out[name] = {"t_1thread_s": round(t1, 4), f"t_{T}threads_s": round(tT, 4),
                         "speedup": round(t1 / tT, 2)}
            self.logger.info(f"{name}: 1 thread {t1:.3f}s | {T} threads {tT:.3f}s | "
                             f"speed-up {t1 / tT:.2f}x")
        self.save(out, "gil_check.json")
        return out

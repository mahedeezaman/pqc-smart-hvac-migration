"""
Stress test benchmark.
Tests concurrent sessions, throughput, and memory leak detection.
Answers: how many simultaneous HVAC devices can the proxy handle?
"""

import time
import threading
from benchmarks.base import BaseBenchmark
from core.crypto.pqc_proxy import PQCProxy, MobileAppSimulator
from core.stats import compute_stats
from core.metrics.timer import now_ns
from core.metrics.memory import get_memory_kb
from infra.config import (STRESS_THREAD_COUNTS, STRESS_SESSIONS_TOTAL,
                           STRESS_SESSIONS_PER_WORKER, STRESS_REPEATS)


class StressBenchmark(BaseBenchmark):

    def __init__(self):
        super().__init__("stress_benchmark")

    def _run_single_session(self, proxy: PQCProxy) -> float:
        """Run one complete handshake. Returns duration in ms."""
        client = MobileAppSimulator(proxy.dsa_public_key)
        t0     = now_ns()
        nonce  = client.initiate_session()
        hs     = proxy.run_handshake(nonce)
        pub    = hs["kem_public_key"]
        client._kem_public_key_received = pub
        ct, _, _ = client.encapsulate(pub)
        decap  = proxy.decapsulate(ct)
        client.verify_and_derive(ct, decap["signature"])
        proxy.end_session()
        return (now_ns() - t0) / 1_000_000.0

    # ── Test 1: Sequential throughput ────────────────────────────────────────
    def _test_throughput(self) -> dict:
        """
        Run STRESS_SESSIONS_TOTAL sessions sequentially as fast as possible.
        Measures: sessions/second, mean latency, memory growth.
        """
        self.logger.info(f"Throughput test: {STRESS_SESSIONS_TOTAL} sequential sessions")
        proxy  = PQCProxy()
        times  = []
        mem_samples = []

        t_wall_start = time.time()
        for i in range(STRESS_SESSIONS_TOTAL):
            times.append(self._run_single_session(proxy))
            if i % 50 == 0:
                mem_samples.append(get_memory_kb())
                self.logger.info(f"  {i}/{STRESS_SESSIONS_TOTAL} | "
                                 f"mem: {mem_samples[-1]:.0f} KB")

        wall_time_s      = time.time() - t_wall_start
        sessions_per_sec = STRESS_SESSIONS_TOTAL / wall_time_s

        # Memory leak check: compare first and last 10% of memory samples
        mem_start = sum(mem_samples[:max(1, len(mem_samples)//5)]) / max(1, len(mem_samples)//5)
        mem_end   = sum(mem_samples[-max(1, len(mem_samples)//5):]) / max(1, len(mem_samples)//5)
        mem_growth_kb = mem_end - mem_start

        stats = compute_stats([int(t * 1_000_000) for t in times])

        return {
            "sessions"           : STRESS_SESSIONS_TOTAL,
            "wall_time_s"        : round(wall_time_s, 2),
            "sessions_per_second": round(sessions_per_sec, 1),
            "latency"            : stats,
            "memory": {
                "start_kb"   : round(mem_start, 1),
                "end_kb"     : round(mem_end, 1),
                "growth_kb"  : round(mem_growth_kb, 1),
                "leak_detected": mem_growth_kb > 5120,  # > 5MB growth = concern
            },
        }

    # ── Test 2: Concurrent sessions ───────────────────────────────────────────
    def _concurrent_once(self, n_threads: int, k: int) -> dict:
        """One repeat: n_threads workers x k sessions each. Workers are created
        and warmed up BEFORE the clock starts; a Barrier releases them together,
        so thread creation is excluded from the throughput measurement."""
        shared = PQCProxy()                       # long-term DSA keypair (read-only)
        barrier = threading.Barrier(n_threads + 1)
        lat  = [[] for _ in range(n_threads)]
        errs = [[] for _ in range(n_threads)]

        def worker(idx):
            proxy = PQCProxy.__new__(PQCProxy)    # own per-session state, shared DSA key
            proxy.kem_alg, proxy.sig_alg = shared.kem_alg, shared.sig_alg
            proxy.dsa_public_key, proxy.dsa_private_key = shared.dsa_public_key, shared.dsa_private_key
            proxy.session_key = None
            proxy.session_nonce_registry = set()
            try:
                self._run_single_session(proxy)   # warm-up, not counted
            except Exception as e:
                errs[idx].append("warmup: " + repr(e))
            barrier.wait()
            for _ in range(k):
                try:
                    lat[idx].append(self._run_single_session(proxy))
                except Exception as e:
                    errs[idx].append(repr(e))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        barrier.wait()                            # all workers ready -> go
        t0 = time.perf_counter()
        for t in threads:
            t.join()
        wall_s = time.perf_counter() - t0
        flat = [x for l in lat for x in l]
        return {"lat": flat, "failed": sum(len(e) for e in errs),
                "errors": [x for e in errs for x in e][:5], "wall_s": wall_s}

    def _test_concurrent(self, n_threads: int) -> dict:
        import statistics as st
        k = STRESS_SESSIONS_PER_WORKER
        self.logger.info(f"Concurrent test: {n_threads} threads x {k} sessions x {STRESS_REPEATS} repeats")
        runs = [self._concurrent_once(n_threads, k) for _ in range(STRESS_REPEATS)]
        tps  = [len(r["lat"]) / r["wall_s"] for r in runs]
        pooled = sorted(x for r in runs for x in r["lat"])
        attempted = n_threads * k * STRESS_REPEATS
        successful = len(pooled)
        failed = sum(r["failed"] for r in runs)
        return {
            "threads"            : n_threads,
            "sessions_per_worker": k,
            "repeats"            : STRESS_REPEATS,
            "attempted"          : attempted,
            "successful"         : successful,
            "failed"             : failed,
            "success_rate_pct"   : round(successful / attempted * 100, 1),
            "mean_latency_ms"    : round(st.mean(pooled), 3) if pooled else 0.0,
            "p95_latency_ms"     : round(pooled[int(0.95 * len(pooled))], 3) if pooled else 0.0,
            "max_latency_ms"     : round(pooled[-1], 3) if pooled else 0.0,
            "throughput_per_sec" : round(st.mean(tps), 1),
            "throughput_std"     : round(st.stdev(tps), 1) if len(tps) > 1 else 0.0,
            "throughput_runs"    : [round(x, 1) for x in tps],
            "errors"             : [e for r in runs for e in r["errors"]][:5],
        }

    # ── Test 3: Extrapolation ─────────────────────────────────────────────────
    def _extrapolate(self, throughput_result: dict) -> dict:
        """
        Given measured sessions/second on Pi 4B (4 cores),
        extrapolate to cloud deployment scenarios.
        """
        # The sequential test runs ONE Python thread, so its rate is the per-core
        # rate; N cores is then N times that (theoretical, linear scaling).
        sps_single_core = throughput_result["sessions_per_second"]
        return {
            "pi4b_single_core_sps"     : round(sps_single_core, 1),
            "pi4b_all_cores_sps"       : round(sps_single_core * 4, 1),
            "cloud_8core_instance_sps" : round(sps_single_core * 8, 1),
            "cloud_32core_instance_sps": round(sps_single_core * 32, 1),
            "note": (
                "Extrapolation assumes linear scaling per core. "
                "Cloud instances use horizontal scaling; "
                "actual throughput depends on network I/O and load balancer."
            ),
        }

    def run(self) -> dict:
        results = {}

        # Test 1: Throughput
        self.logger.info("\n── Test 1: Sequential Throughput ──")
        results["throughput"] = self._test_throughput()
        self.logger.info(
            f"  ✔ {results['throughput']['sessions_per_second']} sessions/sec | "
            f"mem growth: {results['throughput']['memory']['growth_kb']:.1f} KB"
        )

        # Test 2: Concurrent sessions at each thread count
        self.logger.info("\n── Test 2: Concurrent Sessions ──")
        results["concurrent"] = {}
        for n in STRESS_THREAD_COUNTS:
            r = self._test_concurrent(n)
            results["concurrent"][f"{n}_threads"] = r
            self.logger.info(
                f"  {n:>2} threads: {r['success_rate_pct']}% success | "
                f"{r['mean_latency_ms']:.2f}ms mean | "
                f"{r['throughput_per_sec']:.1f} sess/s"
            )

        # Test 3: Extrapolation
        self.logger.info("\n── Test 3: Cloud Extrapolation ──")
        results["extrapolation"] = self._extrapolate(results["throughput"])
        self.logger.info(
            f"  Pi 4B (4 cores): {results['extrapolation']['pi4b_all_cores_sps']} sess/s"
        )
        self.logger.info(
            f"  Cloud 32-core:   {results['extrapolation']['cloud_32core_instance_sps']} sess/s"
        )

        self.save(results, "stress_benchmarks.json")
        return results

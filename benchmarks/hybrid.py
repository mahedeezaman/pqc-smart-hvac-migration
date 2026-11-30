"""
Hybrid benchmark: X25519 vs ML-KEM-768 vs hybrid, same loop,
same timing definition as benchmarks/e2e.py (Steps 1-6), same run. Also reports
handshake bytes on the wire and whether both ends derived the same key.
"""
from benchmarks.base import BaseBenchmark
from benchmarks.e2e import E2EBenchmark
from core.crypto.pqc_proxy import PQCProxy, MobileAppSimulator
from core.crypto.ecdh_baseline import ECDHBaseline, ECDHClientSimulator
from core.crypto.hybrid_proxy import HybridProxy, HybridClient
from core.stats import compute_stats
from core.metrics.timer import now_ns, sleep_ms
from infra.config import WARMUP_RUNS, MEASURED_RUNS, SLEEP_BETWEEN_MS


class HybridBenchmark(BaseBenchmark):
    def __init__(self):
        super().__init__("hybrid_benchmark")
        self._e2e = E2EBenchmark()

    def _hybrid_session(self, proxy, client):
        t0 = now_ns()
        nonce = client.initiate_session()
        hs = proxy.run_handshake(nonce)
        ct, cx = client.encapsulate(hs["kem_public_key"], hs["x25519_public_key"])
        d = proxy.decapsulate(ct, cx)
        ck = client.verify_and_derive(d["signature"])
        t = now_ns() - t0
        match = (ck == bytes(proxy.session_key))
        # AEAD round trip in both directions (not timed)
        n, c = client.encrypt_command("SET_TEMP:22"); assert proxy.decrypt_command(n, c) == b"SET_TEMP:22"
        n, c = proxy.encrypt_response(b"ACK:22");     assert client.decrypt_response(n, c) == "ACK:22"
        proxy.end_session(); client.end_session()
        return t, match

    def _sizes(self):
        """Handshake bytes actually produced (nonce + Step2 + Step3 + signature)."""
        p = PQCProxy(); c = MobileAppSimulator(p.dsa_public_key)
        n = c.initiate_session(); pk = p.run_handshake(n)["kem_public_key"]
        ct, _, _ = c.encapsulate(pk); sig = p.decapsulate(ct)["signature"]
        pq = len(n) + len(pk) + len(ct) + len(sig)
        hp = HybridProxy(); hc = HybridClient(hp.dsa_public_key)
        n = hc.initiate_session(); h = hp.run_handshake(n)
        ct, cx = hc.encapsulate(h["kem_public_key"], h["x25519_public_key"]); sig = hp.decapsulate(ct, cx)["signature"]
        hy = len(n) + len(h["kem_public_key"]) + len(h["x25519_public_key"]) + len(ct) + len(cx) + len(sig)
        s = ECDHBaseline(); k = ECDHClientSimulator(s.verify_key)
        n = k.initiate_session(); sp, _ = s.keygen(); cp, _, _ = k.client_keygen_and_exchange(sp)
        sg = s.compute_shared_secret(cp, n, sp)["signature"]
        cl = len(n) + len(sp) + len(cp) + len(sg)
        return {"x25519_ed25519_bytes": cl, "mlkem768_mldsa65_bytes": pq, "hybrid_bytes": hy}

    def run(self):
        e = self._e2e
        # X25519 + Ed25519 baseline
        srv = ECDHBaseline(); cli = ECDHClientSimulator(srv.verify_key); xs = []
        for _ in range(WARMUP_RUNS): e._run_ecdh_session(srv, cli); cli = ECDHClientSimulator(srv.verify_key)
        for _ in range(MEASURED_RUNS):
            xs.append(e._run_ecdh_session(srv, cli)[0]); cli = ECDHClientSimulator(srv.verify_key); sleep_ms(SLEEP_BETWEEN_MS)
        # ML-KEM-768 + ML-DSA-65
        px = PQCProxy(); pc = MobileAppSimulator(px.dsa_public_key); ps = []
        for _ in range(WARMUP_RUNS): e._run_pqc_session(px, pc); pc = MobileAppSimulator(px.dsa_public_key)
        for _ in range(MEASURED_RUNS):
            ps.append(e._run_pqc_session(px, pc)[0]); pc = MobileAppSimulator(px.dsa_public_key); sleep_ms(SLEEP_BETWEEN_MS)
        # Hybrid
        hp = HybridProxy(); hc = HybridClient(hp.dsa_public_key); hs, ok = [], 0
        for _ in range(WARMUP_RUNS): self._hybrid_session(hp, hc); hc = HybridClient(hp.dsa_public_key)
        for _ in range(MEASURED_RUNS):
            t, m = self._hybrid_session(hp, hc); hs.append(t); ok += int(m)
            hc = HybridClient(hp.dsa_public_key); sleep_ms(SLEEP_BETWEEN_MS)
        res = {
            "x25519_ed25519": compute_stats(xs),
            "mlkem768_mldsa65": compute_stats(ps),
            "hybrid_x25519_mlkem768_mldsa65": compute_stats(hs),
            "hybrid_key_match": {"matching": ok, "total": MEASURED_RUNS},
            "handshake_bytes": self._sizes(),
        }
        for k, v in res.items():
            if "mean_ms" in v: self.logger.info(f"{k}: mean {v['mean_ms']} ms, p95 {v['p95_ms']} ms")
        self.logger.info(f"hybrid keys matched {ok}/{MEASURED_RUNS}; bytes {res['handshake_bytes']}")
        self.save(res, "hybrid_benchmarks.json")
        return res

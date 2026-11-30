"""LaTeX table generation — reads results/, writes latex_tables.tex."""

from infra.logger import get_logger
from infra.storage import load_json
from infra.config import RESULTS_DIR, MEASURED_RUNS, WARMUP_RUNS

logger = get_logger("tables")


def _load(f):
    try:
        return load_json(f)
    except FileNotFoundError:
        return None


def _hline():
    return "\\hline"


def generate_all_tables() -> str:
    lines = []

    def L(s=""):
        lines.append(s)

    # ── Table 1: Operation Latency ───────────────────────────────
    d = _load("operation_benchmarks.json")
    if d:
        data = d["results"]
        L("% TABLE 1: Operation Latency")
        L("\\begin{table}[t]\\centering")
        L(f"\\caption{{Mean operation latency (ms) on")
        L(f"Raspberry Pi~4B. Values: mean~$\\pm$~std ({MEASURED_RUNS} runs, "
          f"{WARMUP_RUNS} warm-up, CPU at 1800~MHz).}}")
        L("\\label{tab:latency}")
        L("\\begin{tabular}{llrrr}")
        L(_hline())
        L("Config & Op & Mean (ms) & Std & P95 \\\\")
        L(_hline())
        for cfg, ops in data.items():
            cfg_l = cfg.replace("_", "\\_").replace("+", " $+$ ")
            first = True
            for op in ["keygen", "encap", "exchange", "decap", "sign", "verify"]:
                if op not in ops or "mean_ms" not in ops[op]:
                    continue
                v = ops[op]
                c = cfg_l if first else ""
                first = False
                L(f"{c} & {op} & {v['mean_ms']:.4f} & {v['std_ms']:.4f} & "
                  f"{v['p95_ms']:.4f} \\\\")
            L(_hline())
        L("\\end{tabular}\\end{table}")
        L()

    # ── Table 2: Artifact Sizes ───────────────────────────────────────────
    if d:
        L("% TABLE 2: Artifact Sizes")
        L("\\begin{table}[t]\\centering")
        L("\\caption{Public key, ciphertext, shared secret, and signature sizes (bytes).}")
        L("\\label{tab:sizes}")
        L("\\begin{tabular}{lrrrr}")
        L(_hline())
        L("Config & PK (B) & CT (B) & SS (B) & Sig (B) \\\\")
        L(_hline())
        for cfg, ops in data.items():
            if "sizes" not in ops:
                continue
            s = ops["sizes"]
            cfg_l = cfg.replace("_", "\\_").replace("+", " $+$ ")
            L(f"{cfg_l} & {s.get('kem_pk_bytes','--')} & "
              f"{s.get('kem_ct_bytes','--')} & {s.get('kem_ss_bytes','--')} & "
              f"{s.get('dsa_sig_bytes','--')} \\\\")
        L(_hline())
        L("\\end{tabular}\\end{table}")
        L()

    # ── Table 3: End-to-End Handshake ─────────────────────────────────────
    d = _load("e2e_benchmarks.json")
    if d:
        data = d.get("results", d)
        L("% TABLE 3: End-to-End Handshake")
        L("\\begin{table}[t]\\centering")
        L(f"\\caption{{Post-quantum handshake latency (Steps~1--6) and command "
          f"round-trip ({MEASURED_RUNS} runs, long-term DSA keypair persists "
          f"across sessions).}}")
        L("\\label{tab:e2e}")
        L("\\begin{tabular}{llrrr}")
        L(_hline())
        L("Config & Phase & Mean (ms) & Std & P95 \\\\")
        L(_hline())
        for key, label in [("ECDH_baseline", "ECDH baseline"),
                            ("ML-KEM-768_proxy", "ML-KEM-768 proxy")]:
            if key not in data:
                continue
            first = True
            for phase, plabel in [
                ("handshake_steps1to6", "Handshake (Steps~1--6)"),
                ("command_encrypt", "Cmd encrypt"),
                ("command_decrypt", "Cmd decrypt"),
            ]:
                if phase not in data[key]:
                    continue
                v = data[key][phase]
                c = label if first else ""
                first = False
                L(f"{c} & {plabel} & {v['mean_ms']:.4f} & {v['std_ms']:.4f} & "
                  f"{v['p95_ms']:.4f} \\\\")
            L(_hline())
        L("\\end{tabular}\\end{table}")
        L()

    # ── Table 4: Network Latency ──────────────────────────────────────────
    d = _load("network_benchmarks.json")
    if d:
        data = d["results"]
        L("% TABLE 4: Network Latency Impact")
        L("\\begin{table}[t]\\centering")
        L(f"\\caption{{ML-KEM-768 handshake latency under simulated network RTT "
          f"({MEASURED_RUNS} runs each, 4 one-way hops simulated).}}")
        L("\\label{tab:network}")
        L("\\begin{tabular}{rrr}")
        L(_hline())
        L("RTT (ms) & Mean (ms) & P95 (ms) \\\\")
        L(_hline())
        for v in data.values():
            L(f"{v['network_rtt_ms']} & {v['mean_ms']:.3f} & "
              f"{v['p95_ms']:.3f} \\\\")
        L(_hline())
        L("\\end{tabular}\\end{table}")
        L()

    # ── Table 5: Side-Channel (Pass/Fail Tests) ───────────────────────────
    d = _load("sidechannel_analysis.json")
    any_dag = False
    if d:
        L("% TABLE 5: Side-Channel Analysis")
        L("\\begin{table}[t]\\centering")
        L("\\caption{Side-channel analysis results. Memory forensics, MITM "
          "simulation, nonce collision, and TVLA are pass/fail tests against "
          "documented methodologies; the timing/AES-GCM baseline comparison "
          "in Table~\\ref{tab:cvbaseline} is descriptive, not pass/fail.}")
        L("\\label{tab:sidechannel}")
        L("\\begin{tabular}{lll}")
        L(_hline())
        L("Test & Key Result & Status \\\\")
        L(_hline())
        for key, r in d.items():
            if not isinstance(r, dict) or "passed" not in r:
                continue  # excludes timing_baseline_relative (descriptive, no verdict)
            test = r.get("test", key)
            if len(test) > 42:
                test = test[:39] + "..."
            if "t_statistic" in r:
                val = (f"$t={r['t_statistic']:.3f}$ "
                       f"(thresh $\\pm{r['threshold']}$)")
            elif "unique_nonces" in r:
                val = (f"{r['unique_nonces']}/{r['nonces_generated']} unique, "
                       f"$P={r.get('theoretical_probability','--')}$")
            elif "mitm_blocked_by_mldsa" in r:
                val = f"ML-DSA raised {r.get('exception_raised','exception')}"
            elif "key_found_after_end" in r:
                val = "Not found (zeroized)" if not r["key_found_after_end"] else "Found\\dag"
                if r["key_found_after_end"]:
                    any_dag = True
            else:
                val = "--"
            status = "\\checkmark" if r["passed"] else "\\dag"
            if not r["passed"]:
                any_dag = True
            L(f"{test} & {val} & ${status}$ \\\\")
        L(_hline())
        if any_dag:
            L("\\multicolumn{3}{l}{\\dag~See Section~7 for discussion of this result.} \\\\")
        L("\\end{tabular}\\end{table}")
        L()

        # ── Table 5b: Timing/AES-GCM Baseline (Descriptive) ───────────────
        cv = d.get("timing_baseline_relative")
        if cv:
            aes = cv.get("aes_gcm_baseline", {})
            proxy = cv.get("pqc_proxy_decapsulate", {})
            L("% TABLE 5b: Timing CV Relative to AES-256-GCM Baseline")
            L("\\begin{table}[t]\\centering")
            L(f"\\caption{{Timing variability (coefficient of variation) of the "
              f"architecture's decapsulation path relative to an AES-256-GCM "
              f"baseline measured in the same run ({cv.get('n_per_operation','--')} "
              f"samples each). Descriptive noise-floor comparison, not a pass/fail "
              f"test; see Table~\\ref{{tab:sidechannel}} for the TVLA leakage "
              f"assessment on this same path.}}")
            L("\\label{tab:cvbaseline}")
            L("\\begin{tabular}{lrr}")
            L(_hline())
            L("Operation & Mean (ms) & CV (\\%) \\\\")
            L(_hline())
            L(f"AES-256-GCM (baseline) & {aes.get('mean_ms','--')} & {aes.get('cv_pct','--')} \\\\")
            L(f"PQCProxy.decapsulate() & {proxy.get('mean_ms','--')} & {proxy.get('cv_pct','--')} \\\\")
            L(_hline())
            L(f"\\multicolumn{{3}}{{l}}{{Difference: "
              f"{proxy.get('cv_relative_to_baseline_pp','--')} percentage points "
              f"vs.\\ baseline.}} \\\\")
            L("\\end{tabular}\\end{table}")
            L()

    # ── Table 6: ESP32-S3 measurements ───────────────────────────────────
    d = _load("esp32_results.json")
    if d and d.get("available"):
        m, c = d["mlkem768"], d.get("classical", {})
        L("% TABLE 6: ESP32-S3 - measured ML-KEM-768 and classical timing")
        L("\\begin{table}[t]\\centering")
        L("\\caption{ESP32-S3 measurements. ML-KEM-768 is the PQClean "
          "\\texttt{ml-kem-768/clean} implementation; stack is the peak stack use of one "
          "call. The classical timings come from a separate mbedTLS run on the same board.}")
        L("\\label{tab:esp32}")
        L("\\begin{tabular}{lrr}")
        L(_hline())
        L("Operation & Mean (ms) & Peak stack (KB) \\\\")
        L(_hline())
        for key, label in (("keygen", "ML-KEM-768 key generation"),
                           ("encap", "ML-KEM-768 encapsulation"),
                           ("decap", "ML-KEM-768 decapsulation")):
            L(f"{label} & {m[key]['mean_ms']:.2f} & {m[key]['peak_stack_bytes'] / 1024:.1f} \\\\")
        if c.get("aes128_mean_ms") is not None:
            L(f"AES-128 encrypt (mbedTLS) & {c['aes128_mean_ms']:.4f} & -- \\\\")
        if c.get("ecdh_p256_keygen_mean_ms") is not None:
            L(f"ECDH-P256 key generation (mbedTLS) & {c['ecdh_p256_keygen_mean_ms']:.2f} & -- \\\\")
        L(_hline())
        match = "yes" if m["shared_secrets_match"] else "NO"
        L(f"\\multicolumn{{3}}{{l}}{{{m['chip']}, {m['cpu_mhz']}~MHz; free heap before the test: "
          f"{m['heap_free_before_bytes'] / 1024:.0f}~KB; shared secrets match: {match}.}} \\\\")
        L("\\end{tabular}\\end{table}")
        L()

    # ── Table 7 & 8: Stress Test ───────────────────────────────────────────
    d = _load("stress_benchmarks.json")
    if d:
        data = d["results"]
        concurrent = data.get("concurrent", {})
        throughput = data.get("throughput", {})
        extrap = data.get("extrapolation", {})

        if concurrent:
            L("% TABLE 7: Stress Test — Concurrent Sessions")
            L("\\begin{table}[t]\\centering")
            L("\\caption{ML-KEM-768 proxy performance under concurrent load "
              "(Raspberry Pi~4B).}")
            L("\\label{tab:stress}")
            L("\\begin{tabular}{rrrrrr}")
            L(_hline())
            L("Threads & OK/Failed & Mean (ms) & P95 (ms) & Max (ms) & Sessions/s ($\\pm$ std) \\\\")
            L(_hline())
            for v in concurrent.values():
                # tolerant of both the old and the new stress-result format
                ok  = v.get('successful', '--'); bad = v.get('failed', '--')
                p95 = f"{v['p95_latency_ms']:.2f}" if 'p95_latency_ms' in v else '--'
                std = f" $\\pm$ {v['throughput_std']:.1f}" if 'throughput_std' in v else ''
                L(f"{v['threads']} & {ok}/{bad} & "
                  f"{v['mean_latency_ms']:.2f} & {p95} & {v['max_latency_ms']:.2f} & "
                  f"{v['throughput_per_sec']:.1f}{std} \\\\")
            L(_hline())
            if throughput:
                mem = throughput.get("memory", {})
                L(f"\\multicolumn{{6}}{{l}}{{Sequential throughput: "
                  f"{throughput.get('sessions_per_second','--')} sessions/s over "
                  f"{throughput.get('sessions','--')} sessions "
                  f"({throughput.get('wall_time_s','--')}~s). "
                  f"Process memory growth: {mem.get('growth_kb','--')}~KB "
                  f"({'above the 5~MB threshold' if mem.get('leak_detected') else 'no substantial growth observed'}).}} \\\\")
            L("\\end{tabular}\\end{table}")
            L()

        if extrap:
            L("% TABLE 8: Cloud Throughput Extrapolation")
            L("\\begin{table}[t]\\centering")
            L("\\caption{Extrapolated ML-KEM-768 proxy throughput for deployment "
              "scenarios. Based on measured Pi~4B performance, assuming linear "
              "per-core scaling. Theoretical values, not measured.}")
            L("\\label{tab:extrapolation}")
            L("\\begin{tabular}{lr}")
            L(_hline())
            L("Deployment Scenario & Sessions / Second \\\\")
            L(_hline())
            L(f"Raspberry Pi~4B (1 core) & {extrap.get('pi4b_single_core_sps','--')} \\\\")
            L(f"Raspberry Pi~4B (4 cores) & {extrap.get('pi4b_all_cores_sps','--')} \\\\")
            L(f"Cloud instance (8 cores) & {extrap.get('cloud_8core_instance_sps','--')} \\\\")
            L(f"Cloud instance (32 cores) & {extrap.get('cloud_32core_instance_sps','--')} \\\\")
            L(_hline())
            L("\\multicolumn{2}{l}{Linear scaling assumed. Actual cloud throughput "
              "depends on network I/O and load balancing.} \\\\")
            L("\\end{tabular}\\end{table}")
            L()

    # ── Hybrid handshake ─────────────────────────────────────────────────
    d = _load("hybrid_benchmarks.json")
    if d:
        r = d["results"]
        L("% TABLE: Hybrid X25519 + ML-KEM-768 handshake")
        L("\\begin{table}[t]\\centering")
        L("\\caption{Handshake latency (Steps 1--6) and handshake bytes: classical, post-quantum "
          "and hybrid configurations (Raspberry Pi~4B).}")
        L("\\label{tab:hybrid}")
        L("\\begin{tabular}{lrrrr}")
        L(_hline())
        L("Configuration & Mean (ms) & Std (ms) & P95 (ms) & Bytes \\\\")
        L(_hline())
        for label, key, bkey in (
                ("X25519 + Ed25519", "x25519_ed25519", "x25519_ed25519_bytes"),
                ("ML-KEM-768 + ML-DSA-65", "mlkem768_mldsa65", "mlkem768_mldsa65_bytes"),
                ("Hybrid X25519 + ML-KEM-768 + ML-DSA-65",
                 "hybrid_x25519_mlkem768_mldsa65", "hybrid_bytes")):
            st = r[key]
            L(f"{label} & {st['mean_ms']:.3f} & {st['std_ms']:.3f} & {st['p95_ms']:.3f} & "
              f"{r['handshake_bytes'][bkey]} \\\\")
        L(_hline())
        km = r["hybrid_key_match"]
        L(f"\\multicolumn{{5}}{{l}}{{Hybrid session keys matched at both ends in "
          f"{km['matching']}/{km['total']} runs.}} \\\\")
        L("\\end{tabular}\\end{table}")
        L()

    # ── Proxy <-> MQTT broker over TLS 1.3 ───────────────────────────────
    d = _load("mqtt_benchmarks.json")
    if d:
        r = d["results"]
        pr, nc = r["persistent"], r["new_connection_per_trial"]
        L("% TABLE: Proxy <-> TLS 1.3 MQTT broker")
        L("\\begin{table}[t]\\centering")
        L("\\caption{Command/response round trip between the proxy and a TLS~1.3 MQTT "
          "broker with a simulated HVAC device.}")
        L("\\label{tab:mqtt}")
        L("\\begin{tabular}{lrrr}")
        L(_hline())
        L("Measurement & Mean (ms) & Std (ms) & P95 (ms) \\\\")
        L(_hline())
        for label, st in (("Command round trip (persistent connection)", pr["total_rtt"]),
                          ("\\quad of which proxy AES-GCM processing", pr["proxy_crypto"]),
                          ("\\quad of which network and broker", pr["network_and_broker"]),
                          ("Connection setup (TCP + TLS~1.3 + MQTT)", nc["connect_tls_subscribe"]),
                          ("First command after new connection", nc["first_command_rtt"])):
            L(f"{label} & {st['mean_ms']:.3f} & {st['std_ms']:.3f} & {st['p95_ms']:.3f} \\\\")
        L(_hline())
        L(f"\\multicolumn{{4}}{{l}}{{Negotiated {r['tls_version_negotiated']}; "
          f"{pr['responses_received']}/{pr['commands_sent']} commands answered, "
          f"{pr['timeouts']} timeouts.}} \\\\")
        L("\\end{tabular}\\end{table}")
        L()

    # ── GIL check ────────────────────────────────────────────────────────
    d = _load("gil_check.json")
    if d:
        r = d["results"]
        T = r["threads"]
        L("% TABLE: GIL check")
        L("\\begin{table}[t]\\centering")
        L(f"\\caption{{Same total work in 1 thread versus {T} threads. A speed-up near {T} "
          f"means the GIL is released during the native call.}}")
        L("\\label{tab:gil}")
        L("\\begin{tabular}{lrrr}")
        L(_hline())
        L(f"Operation & 1 thread (s) & {T} threads (s) & Speed-up \\\\")
        L(_hline())
        for label, key in (("ML-KEM-768 decapsulation", "ml_kem_768_decap"),
                           ("ML-DSA-65 signing", "ml_dsa_65_sign"),
                           ("Pure-Python control", "pure_python_control")):
            v = r[key]
            L(f"{label} & {v['t_1thread_s']:.3f} & {v[f't_{T}threads_s']:.3f} & "
              f"{v['speedup']:.2f} \\\\")
        L(_hline())
        L(f"\\multicolumn{{4}}{{l}}{{{r['cpu_count']} CPU cores available.}} \\\\")
        L("\\end{tabular}\\end{table}")
        L()

    out = "\n".join(lines)
    out_path = RESULTS_DIR / "latex_tables.tex"
    with open(out_path, "w") as f:
        f.write(out)
    logger.info(f"All tables saved to: {out_path}")
    return out

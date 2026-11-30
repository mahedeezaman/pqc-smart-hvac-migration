"""
Proxy <-> TLS 1.3 MQTT broker <-> simulated HVAC device.
Mobile-app -> proxy hop stays in-process (as in the rest of the paper); the proxy ->
cloud-side endpoint hop is a REAL TLS 1.3 connection to Mosquitto, and the device
simulator answers over MQTT. Measured per command (proxy-side clock):
  total   = decrypt(AES-GCM) -> publish -> broker -> device -> broker -> receive -> encrypt response
  crypto  = AES-GCM decrypt + encrypt only
  network = total - crypto
Mode A: one persistent connection, MEASURED_RUNS commands.
Mode B: new connection per trial (TCP + TLS 1.3 + MQTT CONNECT + SUBSCRIBE time, then 1 command).
Env: MQTT_HOST, MQTT_PORT (8883), MQTT_CA, MQTT_RUNS, MQTT_SETUP_RUNS.  paho-mqtt >= 2.0.
"""
import os, ssl, socket, threading
import paho.mqtt.client as mqtt
from benchmarks.base import BaseBenchmark
from core.crypto.pqc_proxy import PQCProxy, MobileAppSimulator
from core.stats import compute_stats
from core.metrics.timer import now_ns, sleep_ms
from infra.config import MEASURED_RUNS, WARMUP_RUNS, SLEEP_BETWEEN_MS, ROOT_DIR

HOST = os.environ.get("MQTT_HOST", "127.0.0.1")
PORT = int(os.environ.get("MQTT_PORT", "8883"))
CA   = os.environ.get("MQTT_CA", str(ROOT_DIR / "mqtt" / "certs" / "ca.crt"))
RUNS = int(os.environ.get("MQTT_RUNS", MEASURED_RUNS))
SETUP_RUNS = int(os.environ.get("MQTT_SETUP_RUNS", 100))
TIMEOUT_S = 5.0


class _Link:
    """Proxy-side MQTT connection to the broker."""
    def __init__(self):
        self.c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
        self.c.tls_set(ca_certs=CA, tls_version=ssl.PROTOCOL_TLS_CLIENT)
        self.subscribed = threading.Event()
        self.reply = threading.Event()
        self.expect = None
        self.c.on_connect = lambda c, u, f, rc, p: c.subscribe("hvac/resp", qos=1)
        self.c.on_subscribe = lambda c, u, mid, rcs, p: self.subscribed.set()
        self.c.on_message = self._msg
        self.tls_version = None

    def _msg(self, c, u, m):
        if m.payload.split(b"|", 1)[0] == self.expect:
            self.reply.set()

    def open(self):
        self.c.connect(HOST, PORT, keepalive=60)
        self.c.loop_start()
        if not self.subscribed.wait(TIMEOUT_S):
            raise TimeoutError("connect/subscribe timed out")
        try:
            self.c.socket().setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)  # avoid Nagle/delayed-ACK stalls
            self.tls_version = self.c.socket().version()
        except Exception: pass

    def roundtrip(self, msg_id: bytes, plaintext: bytes) -> bool:
        self.expect = msg_id; self.reply.clear()
        self.c.publish("hvac/cmd", msg_id + b"|" + plaintext, qos=1)
        return self.reply.wait(TIMEOUT_S)

    def close(self):
        self.c.loop_stop(); self.c.disconnect()


class MQTTBenchmark(BaseBenchmark):
    def __init__(self):
        super().__init__("mqtt_benchmark")

    def _session(self):
        proxy = PQCProxy(); app = MobileAppSimulator(proxy.dsa_public_key)
        n = app.initiate_session(); pk = proxy.run_handshake(n)["kem_public_key"]
        app._kem_public_key_received = pk
        ct, _, _ = app.encapsulate(pk)
        app.verify_and_derive(ct, proxy.decapsulate(ct)["signature"])
        return proxy, app

    def _one_command(self, proxy, app, link, i):
        nonce, ct = app.encrypt_command("SET_TEMP:22")
        t0 = now_ns()
        pt = proxy.decrypt_command(nonce, ct)
        t1 = now_ns()
        ok = link.roundtrip(str(i).encode(), pt)
        t2 = now_ns()
        rn, rc = proxy.encrypt_response(b"ACK:22")
        t3 = now_ns()
        assert app.decrypt_response(rn, rc) == "ACK:22"
        return ok, (t3 - t0), (t1 - t0) + (t3 - t2), (t2 - t1)

    def run(self):
        proxy, app = self._session()
        # ---- Mode A: persistent connection ----
        link = _Link(); link.open(); tls = link.tls_version
        self.logger.info(f"Connected, negotiated {tls}")
        for i in range(WARMUP_RUNS): self._one_command(proxy, app, link, -i - 1)
        tot, cry, net, lost = [], [], [], 0
        for i in range(RUNS):
            ok, t, c, n = self._one_command(proxy, app, link, i)
            if ok: tot.append(t); cry.append(c); net.append(n)
            else: lost += 1
            sleep_ms(SLEEP_BETWEEN_MS)
        link.close()
        # ---- Mode B: connection setup per trial ----
        setup, first = [], []
        for j in range(SETUP_RUNS):
            l = _Link(); t0 = now_ns(); l.open(); setup.append(now_ns() - t0)
            ok, t, _, _ = self._one_command(proxy, app, l, 10_000_000 + j)
            if ok: first.append(t)
            l.close(); sleep_ms(SLEEP_BETWEEN_MS)
        res = {
            "broker": f"{HOST}:{PORT}", "tls_version_negotiated": tls,
            "persistent": {"commands_sent": RUNS, "responses_received": len(tot), "timeouts": lost,
                           "total_rtt": compute_stats(tot), "proxy_crypto": compute_stats(cry),
                           "network_and_broker": compute_stats(net)},
            "new_connection_per_trial": {"trials": SETUP_RUNS,
                                         "connect_tls_subscribe": compute_stats(setup),
                                         "first_command_rtt": compute_stats(first)},
        }
        self.logger.info(f"persistent: mean RTT {res['persistent']['total_rtt']['mean_ms']} ms, "
                         f"crypto {res['persistent']['proxy_crypto']['mean_ms']} ms, lost {lost}")
        self.logger.info(f"setup: mean {res['new_connection_per_trial']['connect_tls_subscribe']['mean_ms']} ms")
        self.save(res, "mqtt_benchmarks.json")
        return res

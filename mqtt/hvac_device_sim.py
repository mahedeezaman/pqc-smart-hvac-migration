"""Simulated HVAC device: subscribes to hvac/cmd, answers on hvac/resp.
Usage: MQTT_HOST=<broker> MQTT_CA=certs/ca.crt python3 mqtt/hvac_device_sim.py
Requires paho-mqtt >= 2.0."""
import os, socket
import paho.mqtt.client as mqtt

HOST = os.environ.get("MQTT_HOST", "127.0.0.1")
PORT = int(os.environ.get("MQTT_PORT", "8883"))
CA   = os.environ.get("MQTT_CA", "certs/ca.crt")

def on_connect(c, u, flags, rc, props):
    print("device connected:", rc)
    c.socket().setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    c.subscribe("hvac/cmd", qos=1)

def on_message(c, u, msg):
    msg_id, _, cmd = msg.payload.partition(b"|")
    c.publish("hvac/resp", msg_id + b"|ACK:" + cmd, qos=1)

c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="hvac-device-sim")
c.tls_set(ca_certs=CA)
c.on_connect, c.on_message = on_connect, on_message
c.connect(HOST, PORT, keepalive=60)
c.loop_forever()

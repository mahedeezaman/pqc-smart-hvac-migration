#!/usr/bin/env bash
# Usage: ./gen_certs.sh <broker-hostname-or-IP>     (run once, on the broker machine)
# Creates a private CA + a broker certificate whose SAN matches <broker-hostname-or-IP>.
set -euo pipefail
HOST="${1:?usage: gen_certs.sh <broker-hostname-or-IP>}"
mkdir -p certs && cd certs
if [[ "$HOST" =~ ^[0-9.]+$ ]]; then SAN="IP:$HOST"; else SAN="DNS:$HOST"; fi
openssl req -x509 -newkey rsa:3072 -nodes -days 365 -keyout ca.key -out ca.crt -subj "/CN=HVAC-Test-CA"
openssl req -newkey rsa:3072 -nodes -keyout server.key -out server.csr -subj "/CN=$HOST"
printf "subjectAltName=%s\n" "$SAN" > san.ext
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 365 -extfile san.ext
rm -f server.csr san.ext
echo "Done. Copy certs/ca.crt to the Pi (the proxy) and to the device-simulator machine."

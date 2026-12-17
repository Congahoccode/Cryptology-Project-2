#!/usr/bin/env bash
# Generate a local development CA and a server certificate signed by it.
#   usage: scripts/gen_certs.sh [out_dir=./certs] [extra SAN, e.g. IP:192.168.1.10]
# Clients trust the CA via --ca <out_dir>/ca.crt (or copy it to ~/.securenotes/ca.crt).
set -euo pipefail
OUT="${1:-./certs}"
EXTRA_SAN="${2:-}"
mkdir -p "$OUT"
umask 077

SAN="DNS:localhost,IP:127.0.0.1"
[[ -n "$EXTRA_SAN" ]] && SAN="$SAN,$EXTRA_SAN"

# CA: ECDSA P-256, 1 year
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT/ca.key" -out "$OUT/ca.crt" -days 365 \
    -subj "/CN=SecureNotes Dev CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null

# Server key + CSR + certificate
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT/server.key" -out "$OUT/server.csr" -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in "$OUT/server.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
    -out "$OUT/server.crt" -days 365 -sha256 \
    -extfile <(printf "subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "$SAN") 2>/dev/null
rm -f "$OUT/server.csr" "$OUT/ca.srl"
chmod 644 "$OUT/ca.crt" "$OUT/server.crt"

echo "Generated in $OUT: ca.crt (give to clients), server.crt, server.key (SAN: $SAN)"

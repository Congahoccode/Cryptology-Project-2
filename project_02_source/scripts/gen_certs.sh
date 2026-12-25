#!/usr/bin/env bash
# Generate a local development CA and a server certificate signed by it.
#   usage: scripts/gen_certs.sh [out_dir=./certs] [extra SAN, e.g. IP:192.168.1.10]
# An existing CA in out_dir is reused (clients keep their ca.crt); only the
# server certificate is re-issued. Delete ca.key and ca.crt to start over.
# Clients trust the CA via --ca <out_dir>/ca.crt (or copy it to ~/.securenotes/ca.crt).
set -euo pipefail
OUT="${1:-./certs}"
EXTRA_SAN="${2:-}"
mkdir -p "$OUT"
umask 077

SAN="DNS:localhost,IP:127.0.0.1"
[[ -n "$EXTRA_SAN" ]] && SAN="$SAN,$EXTRA_SAN"

LOG="$(mktemp)"
trap 'rm -f "$LOG"' EXIT
# openssl is chatty on success: show its output only when it fails.
run() { "$@" >"$LOG" 2>&1 || { echo "error: '$1 $2' failed:" >&2; cat "$LOG" >&2; exit 1; }; }

if [[ -f "$OUT/ca.crt" && -f "$OUT/ca.key" ]]; then
    echo "Reusing existing CA in $OUT"
elif [[ -f "$OUT/ca.crt" || -f "$OUT/ca.key" ]]; then
    echo "error: only one of ca.crt / ca.key exists in $OUT; remove it to create a new CA" >&2
    exit 1
else
    # CA: ECDSA P-256, 1 year
    run openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -keyout "$OUT/ca.key" -out "$OUT/ca.crt" -days 365 \
        -subj "/CN=SecureNotes Dev CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign"
fi

# Server key + CSR + certificate
run openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$OUT/server.key" -out "$OUT/server.csr" -subj "/CN=localhost"
printf "subjectAltName=%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" \
    "$SAN" >"$OUT/server.ext"
run openssl x509 -req -in "$OUT/server.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" -CAcreateserial \
    -out "$OUT/server.crt" -days 365 -sha256 -extfile "$OUT/server.ext"
rm -f "$OUT/server.csr" "$OUT/server.ext" "$OUT/ca.srl"
chmod 644 "$OUT/ca.crt" "$OUT/server.crt"

echo "Generated in $OUT: ca.crt (give to clients), server.crt, server.key (SAN: $SAN)"

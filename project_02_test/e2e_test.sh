#!/usr/bin/env bash
# End-to-end encryption, TLS and CLI tests (complements integration_test.sh).
# Usage: e2e_test.sh <dir containing sn_server and sn_client>
set -u
BIN="${1:-$(cd "$(dirname "$0")/../project_02_source/build" && pwd)}"
SRC_DIR="$(cd "$(dirname "$0")/../project_02_source" && pwd)"
WORK="$(mktemp -d)"
PORT=$((20000 + RANDOM % 20000))
URL="https://localhost:$PORT"
DB="$WORK/data/db.json"
PASS=0
FAIL=0
SRV_PID=

stop_server() { [[ -n "$SRV_PID" ]] && kill "$SRV_PID" 2>/dev/null && wait "$SRV_PID" 2>/dev/null; SRV_PID=; }
start_server() {
    "$BIN/sn_server" --port "$PORT" --data "$WORK/data" --secret "$WORK/secret.json" \
        --cert "$WORK/certs/server.crt" --key "$WORK/certs/server.key" 2>>"$WORK/server.log" &
    SRV_PID=$!
    for _ in $(seq 50); do curl -s --cacert "$SN_CA_CERT" "$URL/api/notes" >/dev/null 2>&1 && return; sleep 0.1; done
    echo "server did not start:"; cat "$WORK/server.log"; exit 1
}
trap 'stop_server; rm -rf "$WORK"' EXIT

ok()  { echo "[ OK ] $1"; PASS=$((PASS + 1)); }
bad() { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }
check()  { local d="$1"; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
# run a command that must succeed
expect_ok() { local d="$1"; shift; if "$@" >"$WORK/out" 2>"$WORK/err"; then ok "$d"; else bad "$d"; cat "$WORK/err"; fi; }
# must fail AND say why, so that an unrelated failure does not count as a pass
expect_err() {
    local d="$1" pattern="$2"; shift 2
    if "$@" >"$WORK/out" 2>"$WORK/err"; then bad "$d (unexpectedly succeeded)"
    elif grep -qi -- "$pattern" "$WORK/err"; then ok "$d"
    else bad "$d (wrong error)"; cat "$WORK/err"; fi
}
as() { local u="$1"; shift; SN_HOME="$WORK/home_$u" SN_PASSWORD="$u-password-123" "$BIN/sn_client" --server "$URL" "$@"; }
# db <python statement operating on the dict d>: edit/query the server database
db() { python3 -c 'import json,sys,base64
p=sys.argv[1]; d=json.load(open(p)); exec(sys.argv[2]); json.dump(d,open(p,"w"))' "$DB" "$1"; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["shares"][sys.argv[2]][sys.argv[3]])' "$DB" "$1" "$2"; }

bash "$SRC_DIR/scripts/gen_certs.sh" "$WORK/certs" >/dev/null || exit 1
export SN_CA_CERT="$WORK/certs/ca.crt"
start_server
cd "$WORK"
echo "E2E-MARKER-$(date +%s%N)" >note.txt
for u in alice bob mallory; do as $u register $u >/dev/null && as $u login $u >/dev/null || exit 1; done
NOTE=$(as alice upload note.txt | grep -oE '[0-9a-f]{32}')

echo "== Key exchange and session keys =="
BOB_FP=$(as bob whoami | sed -n 's/^identity fingerprint: //p')
check "fingerprint seen by sender == fingerprint of recipient" test "$(as alice fingerprint bob)" = "$BOB_FP"
S1=$(as alice share-user "$NOTE" bob 2>/dev/null)
S2=$(as alice share-user "$NOTE" bob 2>/dev/null)
check "each share has a fresh ephemeral key" test "$(field "$S1" eph_pub)" != "$(field "$S2" eph_pub)"
check "same note, different ciphertext per session key" \
    bash -c "! cmp -s '$WORK/data/blobs/shares/$S1.bin' '$WORK/data/blobs/shares/$S2.bin'"
expect_ok "recipient derives the key and decrypts share 1" as bob receive "$S1" r1.txt
check "plaintext matches" cmp -s note.txt r1.txt
expect_ok "recipient decrypts share 2" as bob receive "$S2" r2.txt
check "no plaintext anywhere on the server" bash -c "! grep -rq E2E-MARKER '$WORK/data'"
check "client keeps no ephemeral/session key on disk" \
    test "$(ls "$WORK/home_alice" | sort | tr '\n' ' ')" = "known_keys.json session.json "

echo "== Malicious server =="
# flip one byte (XOR, so the value always changes)
python3 -c 'import sys; f=open(sys.argv[1],"r+b"); f.seek(20); b=f.read(1); f.seek(20); f.write(bytes([b[0]^1]))' "$WORK/data/blobs/shares/$S1.bin"
expect_err "modified share ciphertext is detected" "authentication\|decrypt\|tag" as bob receive "$S1" x1.txt
check "no output file after failed decryption" test ! -e x1.txt

stop_server
db "d['shares']['$S2']['eph_pub']=base64.b64encode(bytes([9])+bytes(31)).decode()"
start_server
expect_err "replaced ephemeral public key is detected" "authentication\|decrypt\|tag" as bob receive "$S2" x2.txt

stop_server
cp "$DB" db.good
db "d['users']['bob']['identity_pub']=d['users']['mallory']['identity_pub']"
start_server
expect_err "swapped recipient key is refused (pinned)" "HAS CHANGED" as alice share-user "$NOTE" bob
expect_err "swapped recipient key is refused (--fingerprint)" "fingerprint mismatch" \
    as alice share-user "$NOTE" bob --fingerprint "$BOB_FP"
expect_err "user notices a wrong own public key at login" "does not match your private key" as bob login bob
stop_server
cp db.good "$DB"
start_server
expect_ok "correct fingerprint is accepted" as alice share-user "$NOTE" bob --fingerprint "$BOB_FP"
expect_ok "forget-key removes the pin" as alice forget-key bob

echo "== TLS =="
tls() { echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -CAfile "$SN_CA_CERT" -verify_return_error "$@" >"$WORK/tls" 2>&1; }
check "TLS 1.3 accepted" tls -tls1_3
check "TLS 1.2 accepted" tls -tls1_2
# SECLEVEL=0 lets the test client offer TLS 1.1, so the refusal is the server's.
tls -tls1_1 -cipher 'DEFAULT@SECLEVEL=0'
check "TLS 1.1 refused by the server" grep -q "alert protocol version" "$WORK/tls"
# 127.0.0.2 only reaches a server bound to 0.0.0.0; restart that way for this check
stop_server
"$BIN/sn_server" --host 0.0.0.0 --port "$PORT" --data "$WORK/data" --secret "$WORK/secret.json" \
    --cert "$WORK/certs/server.crt" --key "$WORK/certs/server.key" 2>>"$WORK/server.log" &
SRV_PID=$!
sleep 1
expect_err "certificate for another host name is rejected" "hostname" \
    env SN_HOME="$WORK/home_t" SN_PASSWORD=password123 "$BIN/sn_client" --server "https://127.0.0.2:$PORT" login alice
CA_SUM=$(sha256sum certs/ca.crt)
bash "$SRC_DIR/scripts/gen_certs.sh" "$WORK/certs" IP:127.0.0.2 >/dev/null
check "re-issuing the server certificate keeps the CA" test "$(sha256sum certs/ca.crt)" = "$CA_SUM"

echo "== CLI input validation =="
count() { as alice list | grep "$NOTE" | awk '{print $(NF-1)}'; }
BEFORE=$(count)
expect_err "mistyped option is rejected" "unknown option" as alice share-link "$NOTE" --max-view 1
expect_err "non-numeric ttl is rejected" "must be an integer" as alice share-link "$NOTE" --ttl 10abc
expect_err "negative max-views is rejected" "must be an integer" as alice share-link "$NOTE" --max-views -1
expect_err "extra argument is rejected" "too many arguments" as alice delete "$NOTE" extra
check "rejected commands created no share" test "$(count)" = "$BEFORE"
expect_err "--server differing from the session is refused" "logged in to" \
    env SN_HOME="$WORK/home_alice" "$BIN/sn_client" --server https://other.example:1 list
head -c $((24 * 1024 * 1024)) /dev/zero >big.bin
expect_err "oversized file is refused with a clear message" "too large" as alice upload big.bin
expect_ok "--help exits successfully" "$BIN/sn_client" --help

echo
echo "$PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]

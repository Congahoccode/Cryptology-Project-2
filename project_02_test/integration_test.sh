#!/usr/bin/env bash
# End-to-end test: starts a real server on a temp dir and drives sn_client.
# Usage: integration_test.sh <dir containing sn_server and sn_client>
set -u
BIN="${1:-$(cd "$(dirname "$0")/../project_02_source/build" && pwd)}"
SERVER="$BIN/sn_server"
CLIENT="$BIN/sn_client"
WORK="$(mktemp -d)"
PORT=$((20000 + RANDOM % 20000))
URL="https://localhost:$PORT"
SRC_DIR="$(cd "$(dirname "$0")/../project_02_source" && pwd)"
PASS=0
FAIL=0

cleanup() {
    [[ -n "${SRV_PID:-}" ]] && kill "$SRV_PID" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

ok()   { echo "[ OK ] $1"; PASS=$((PASS + 1)); }
bad()  { echo "[FAIL] $1"; FAIL=$((FAIL + 1)); }
expect_ok()   { local d="$1"; shift; if "$@" >"$WORK/out" 2>"$WORK/err"; then ok "$d"; else bad "$d"; cat "$WORK/err"; fi; }
expect_fail() { local d="$1"; shift; if "$@" >"$WORK/out" 2>"$WORK/err"; then bad "$d (unexpectedly succeeded)"; else ok "$d"; fi; }

# Run client as a given user: each user has its own session dir.
as() { local u="$1" pw="$2"; shift 2; SN_HOME="$WORK/home_$u" SN_PASSWORD="$pw" "$CLIENT" --server "$URL" "$@"; }

# ------------------------------------------------------------------ start server (TLS)
bash "$SRC_DIR/scripts/gen_certs.sh" "$WORK/certs" >/dev/null
export SN_CA_CERT="$WORK/certs/ca.crt"
"$SERVER" --port "$PORT" --data "$WORK/server_data" --secret "$WORK/secret.json" \
    --cert "$WORK/certs/server.crt" --key "$WORK/certs/server.key" 2>"$WORK/server.log" &
SRV_PID=$!
for _ in $(seq 50); do curl -s --cacert "$SN_CA_CERT" "$URL/api/notes" >/dev/null 2>&1 && break; sleep 0.1; done

cd "$WORK"
echo "Top secret: the cake is in the fridge. $(date +%s%N)" >note.txt
head -c 200000 /dev/urandom >blob.bin

echo "== Transport (HTTPS) =="
expect_fail "client refuses plain http:// URL"        env SN_HOME="$WORK/home_t" SN_PASSWORD=x "$CLIENT" --server "http://localhost:$PORT" login alice
# a CA that did not sign the server certificate must be rejected
bash "$SRC_DIR/scripts/gen_certs.sh" "$WORK/othercerts" >/dev/null
expect_fail "client rejects untrusted certificate"    env SN_HOME="$WORK/home_t" SN_CA_CERT="$WORK/othercerts/ca.crt" SN_PASSWORD=x "$CLIENT" --server "$URL" login alice
expect_fail "server does not speak plain HTTP"        curl -sf "http://localhost:$PORT/api/notes"

echo "== Authentication =="
expect_ok   "register alice"                         as alice 'alice-pass-123' register alice
expect_ok   "register bob"                           as bob   'bob-pass-456'   register bob
expect_fail "duplicate username rejected"            as alice 'whatever-pass'  register alice
expect_fail "invalid username rejected"              as x     'whatever-pass'  register 'a/b'
expect_fail "short password rejected"                as y     'short'          register shorty
expect_fail "login with wrong password"              as alice 'wrong-pass-000' login alice
expect_fail "login with unknown user"                as ghost 'whatever-pass'  login ghost
expect_fail "list without login"                     as carol 'x'              list
expect_ok   "login alice"                            as alice 'alice-pass-123' login alice
expect_ok   "login bob"                              as bob   'bob-pass-456'   login bob
if [[ "$(stat -c %a "$WORK/home_alice/session.json")" == "600" ]]; then ok "session file is mode 0600"; else bad "session file permissions"; fi

TOKEN=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["token"])' "$WORK/home_alice/session.json")
# change the first signature character: the last one has unused base64 bits
SIG="${TOKEN##*.}"; C=A; [[ "${SIG:0:1}" == A ]] && C=B
code=$(curl -s --cacert "$SN_CA_CERT" -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${TOKEN%.*}.$C${SIG:1}" "$URL/api/notes")
[[ "$code" == "401" ]] && ok "tampered JWT rejected (401)" || bad "tampered JWT got $code"

echo "== Login lockout (5 failed attempts) =="
expect_ok   "register dave"                          as dave 'dave-pass-1234' register dave
for i in 1 2 3 4 5; do as dave "wrong-pass-$i" login dave >/dev/null 2>&1; done
as dave 'dave-pass-1234' login dave >"$WORK/out" 2>"$WORK/err"
if grep -q "HTTP 429" "$WORK/err"; then ok "6th attempt (correct password) refused: account locked"; else bad "lockout not enforced: $(cat "$WORK/err")"; fi
expect_ok   "lockout does not affect other users"    as alice 'alice-pass-123' login alice

echo "== Encryption / decryption =="
as alice 'alice-pass-123' upload note.txt >"$WORK/up1" 2>&1 && ok "upload text note" || bad "upload text note"
NOTE=$(grep -oE '[0-9a-f]{32}' "$WORK/up1" | head -1)
as alice 'alice-pass-123' upload blob.bin >"$WORK/up2" 2>&1 && ok "upload binary note" || bad "upload binary note"
NOTE2=$(grep -oE '[0-9a-f]{32}' "$WORK/up2" | head -1)

if grep -rq "cake is in the fridge" "$WORK/server_data"; then bad "plaintext found on server!"; else ok "server stores no plaintext"; fi
if grep -q "alice-pass-123" "$WORK/server_data/db.json"; then bad "password found on server!"; else ok "server stores no password"; fi

expect_ok   "download + decrypt text note"           as alice 'alice-pass-123' download "$NOTE" dec.txt
cmp -s note.txt dec.txt && ok "decrypted text == original" || bad "decrypted text differs"
expect_ok   "download + decrypt binary note"         as alice 'alice-pass-123' download "$NOTE2" dec.bin
cmp -s blob.bin dec.bin && ok "decrypted binary == original" || bad "decrypted binary differs"
expect_fail "bob cannot download alice's note"       as bob   'bob-pass-456'   download "$NOTE" stolen.txt

# tamper with the ciphertext on disk -> GCM must refuse it
cp "$WORK/server_data/blobs/notes/$NOTE.bin" "$WORK/orig.bin"
# flip one byte (XOR, so the value always changes)
python3 -c 'import sys; f=open(sys.argv[1],"r+b"); f.seek(20); b=f.read(1); f.seek(20); f.write(bytes([b[0]^1]))' "$WORK/server_data/blobs/notes/$NOTE.bin"
expect_fail "tampered ciphertext detected"           as alice 'alice-pass-123' download "$NOTE" tampered.txt
cp "$WORK/orig.bin" "$WORK/server_data/blobs/notes/$NOTE.bin"

echo "== Time-limited link sharing =="
LINK=$(as alice 'alice-pass-123' share-link "$NOTE" --ttl 2 2>/dev/null)
[[ "$LINK" == *"/s/"*"#k="* ]] && ok "share link created" || bad "share link: $LINK"
expect_ok   "anonymous user opens link"              env SN_HOME="$WORK/home_anon" "$CLIENT" open "$LINK" link.txt
cmp -s note.txt link.txt && ok "link content == original" || bad "link content differs"
expect_fail "link with wrong key rejected"           env SN_HOME="$WORK/home_anon" "$CLIENT" open "${LINK%#k=*}#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" bad.txt
sleep 3
expect_fail "expired link cannot be opened"          env SN_HOME="$WORK/home_anon" "$CLIENT" open "$LINK" late.txt

LINK1=$(as alice 'alice-pass-123' share-link "$NOTE" --ttl 600 --max-views 1 2>/dev/null)
expect_ok   "one-time link: first open"              env SN_HOME="$WORK/home_anon" "$CLIENT" open "$LINK1" once.txt
expect_fail "one-time link: second open refused"     env SN_HOME="$WORK/home_anon" "$CLIENT" open "$LINK1" twice.txt

LINK2=$(as alice 'alice-pass-123' share-link "$NOTE" --ttl 600 2>/dev/null)
T2="${LINK2##*/s/}"; T2="${T2%%#*}"
expect_ok   "owner revokes link"                     as alice 'alice-pass-123' unshare "$T2"
expect_fail "revoked link cannot be opened"          env SN_HOME="$WORK/home_anon" "$CLIENT" open "$LINK2" revoked.txt

echo "== End-to-end sharing (X25519) =="
ST=$(as alice 'alice-pass-123' share-user "$NOTE" bob --ttl 600 2>/dev/null)
[[ ${#ST} -eq 43 ]] && ok "E2E share created" || bad "E2E share token: $ST"
expect_ok   "bob receives and decrypts"              as bob 'bob-pass-456' receive "$ST" bob.txt
cmp -s note.txt bob.txt && ok "bob's copy == original" || bad "bob's copy differs"
expect_ok   "carol registers + logs in"              bash -c "SN_HOME='$WORK/home_carol' SN_PASSWORD='carol-pass-789' '$CLIENT' --server '$URL' register carol && SN_HOME='$WORK/home_carol' SN_PASSWORD='carol-pass-789' '$CLIENT' --server '$URL' login carol"
expect_fail "carol cannot receive bob's share"       as carol 'carol-pass-789' receive "$ST" carol.txt
expect_fail "anonymous cannot fetch user share"      curl -sf --cacert "$SN_CA_CERT" "$URL/api/s/$ST"
expect_fail "share to unknown user rejected"         as alice 'alice-pass-123' share-user "$NOTE" nobody
ST2=$(as alice 'alice-pass-123' share-user "$NOTE" bob --ttl 1 2>/dev/null)
sleep 2
expect_fail "expired E2E share refused"              as bob 'bob-pass-456' receive "$ST2" late2.txt

echo "== Management =="
expect_ok   "alice lists notes"                      as alice 'alice-pass-123' list
grep -q note.txt "$WORK/out" && ok "list shows note.txt" || bad "list output"
expect_ok   "alice deletes note"                     as alice 'alice-pass-123' delete "$NOTE"
expect_fail "deleted note cannot be downloaded"      as alice 'alice-pass-123' download "$NOTE" gone.txt
expect_fail "shares of deleted note are gone"        as bob 'bob-pass-456' receive "$ST" gone2.txt
expect_ok   "logout"                                 as alice 'alice-pass-123' logout
expect_fail "after logout, list fails"               as alice 'alice-pass-123' list

echo
echo "$PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]

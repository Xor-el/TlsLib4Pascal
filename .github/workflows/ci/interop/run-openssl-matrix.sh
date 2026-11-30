#!/usr/bin/env bash
# The lighter interop matrix: our engine against an openssl s_client / s_server peer, both
# directions, for the core TLS 1.3 (and hardened 1.2) cases. No Go needed. Runs locally (Git
# Bash) and on the native and VM CI legs. It needs a real OpenSSL >= 3.x
# (the cells use OpenSSL-specific s_client/s_server flags); anything else is skipped cleanly,
# never failing the leg. Also needs a built OpenSslInterop binary (interop-build.sh compiles it).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../../.." && pwd)"
INTEROP_ROOT="$REPO_ROOT/TlsLib.Interop"
DATA_DIR="$INTEROP_ROOT/Data"
BIN_DIR="$INTEROP_ROOT/FreePascal.Interop/bin"

# Prefer an explicitly pinned OPENSSL; otherwise on macOS reach for Homebrew's openssl@3 - the
# system openssl there is LibreSSL, whose s_client/s_server surface this matrix does not target.
# Same brew formula the FPC libssl shim already relies on, so it is present on the CI runners.
if [ -z "${OPENSSL:-}" ] && [ "$(uname -s)" = "Darwin" ] && command -v brew >/dev/null 2>&1; then
  BREW_SSL="$(brew --prefix openssl@3 2>/dev/null || true)"
  [ -n "$BREW_SSL" ] && [ -x "$BREW_SSL/bin/openssl" ] && OPENSSL="$BREW_SSL/bin/openssl"
fi
OPENSSL="${OPENSSL:-openssl}"

# Suitability guard: require a real OpenSSL >= 3.x. Missing, LibreSSL, or an older build is
# skipped cleanly (clear log, exit 0) - the same graceful stance the hybrid/ECH cells take.
OSSL_VER="$(command -v "$OPENSSL" >/dev/null 2>&1 && "$OPENSSL" version 2>/dev/null || true)"
case "$OSSL_VER" in
  OpenSSL\ [3-9].* | OpenSSL\ [1-9][0-9].*) : ;;
  *)
    echo "::warning::openssl matrix skipped: no suitable OpenSSL (found: ${OSSL_VER:-none})"
    echo "SKIPPED: no suitable OpenSSL (need real OpenSSL >= 3.x; found: ${OSSL_VER:-none})"
    exit 0 ;;
esac

# resolve the driver binary (.exe on Windows)
DRIVER=""
for c in "$BIN_DIR/OpenSslInterop" "$BIN_DIR/OpenSslInterop.exe"; do
  [ -x "$c" ] && DRIVER="$c" && break
done
[ -n "$DRIVER" ] || { echo "ERROR: OpenSslInterop binary not found under $BIN_DIR"; exit 2; }

# shellcheck source=../shared/common.sh
source "$HERE/../shared/common.sh"

TMP="$(mktemp -d)"
# command -p: the system rm; a toolchain rm on PATH cannot delete the MSYS fifo stand-ins
trap 'kill $(jobs -p) 2>/dev/null || true; command -p rm -rf "$TMP"' EXIT

# hex text on stdin to raw bytes on stdout; xxd is not installed on every OS
unhex() {
  if command -v xxd >/dev/null 2>&1; then
    xxd -r -p
  elif command -v perl >/dev/null 2>&1; then
    perl -ne 'chomp; print pack("H*", $_)'
  else
    if ! command -v python3 >/dev/null 2>&1; then
      echo "unhex: needs xxd, perl or python3" >&2
      return 127
    fi
    python3 -c 'import sys, binascii; sys.stdout.buffer.write(binascii.unhexlify(sys.stdin.read().strip()))'
  fi
}

# the cells connect over IPv4, and a bare -accept listens on IPv6 only on some systems
ossl_server() { exec "$OPENSSL" s_server -4 "$@"; }

reap_cell() { # a peer stuck in accept must not outlive its cell
  local _
  for _ in $(seq 1 30); do [ -z "$(jobs -rp)" ] && break; sleep 0.1; done
  kill $(jobs -rp) 2>/dev/null || true
  wait 2>/dev/null || true
}

echo "openssl: $($OPENSSL version)"
echo "driver:  $DRIVER"
FAILURES=0
TOTAL=11

# capability probe: X25519MLKEM768 needs openssl >= 3.5. Older builds skip the hybrid
# H-cells with a logged count - never a silent pass, never a hard fail on an old runner.
HYBRID_OK=0
if "$OPENSSL" list -tls-groups 2>/dev/null | grep -qi 'X25519MLKEM768'; then
  HYBRID_OK=1
  echo "hybrid:  X25519MLKEM768 supported (H-cells enabled)"
else
  echo "hybrid:  X25519MLKEM768 unsupported by this openssl (H-cells skipped)"
fi

# same probe for the P-256 hybrid (RFC 10024); its P-cells mirror the H-cells
PHYBRID_OK=0
if "$OPENSSL" list -tls-groups 2>/dev/null | grep -qi 'SecP256r1MLKEM768'; then
  PHYBRID_OK=1
  echo "hybrid:  SecP256r1MLKEM768 supported (P-cells enabled)"
else
  echo "hybrid:  SecP256r1MLKEM768 unsupported by this openssl (P-cells skipped)"
fi

# --- Cell 1: our server  <-  openssl s_client (openssl strictly verifies our cert) ---
echo "=== cell 1: our server  <-  openssl s_client ==="
ROOTHEX="$(grep '^root_cert=' "$DATA_DIR/Certs/EcP256Chain.txt" | cut -d= -f2)"
echo -n "$ROOTHEX" | unhex > "$TMP/root.der"
"$OPENSSL" x509 -inform DER -in "$TMP/root.der" -outform PEM -out "$TMP/root.pem"
P1=14501
"$DRIVER" --role server --port $P1 --data-dir "$DATA_DIR" > "$TMP/s1.log" 2>&1 &
# wait until the server reports it is listening (robust under CI load vs a fixed sleep)
for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/s1.log" && break; sleep 0.1; done
# hold stdin open briefly so s_client stays connected to print the echo before its
# EOF teardown; capture output and ignore its (benign) non-zero exit so pipefail cannot
# mask a matched echo. Strict verify still holds - a rejected cert aborts before app-data.
{ printf 'PING-CELL-1\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$P1 -tls1_3 \
     -CAfile "$TMP/root.pem" -servername localhost -verify_hostname localhost \
     -verify_return_error > "$TMP/c1.out" 2>"$TMP/c1.err" || true
if grep -q 'PING-CELL-1' "$TMP/c1.out"; then
  echo "  PASS: handshake (strict verify) + app-data echo"
else
  echo "  FAIL: cell 1"; cat "$TMP/s1.log" "$TMP/c1.err"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 2: our client  ->  openssl s_server (we verify openssl's cert) ---
echo "=== cell 2: our client  ->  openssl s_server ==="
# MSYS2_ARG_CONV_EXCL keeps Git Bash from mangling just the /CN=... subject into a
# path (file-path args still convert); it is simply ignored on Linux CI
MSYS2_ARG_CONV_EXCL='/CN=' "$OPENSSL" req -x509 -newkey ec \
  -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout "$TMP/srv_key.pem" -out "$TMP/srv_cert.pem" -days 2 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
P2=14502
ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_3 \
  -accept $P2 -rev -naccept 1 > "$TMP/s2.log" 2>&1 &
# wait until s_server is accepting (it prints ACCEPT) rather than a fixed sleep
for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s2.log" && break; sleep 0.1; done
if ci_run_bounded 120 "$DRIVER" --role client --port $P2 --host localhost --ca "$TMP/srv_cert.pem" \
     --message "hello-cell-2" --data-dir "$DATA_DIR"; then
  echo "  PASS: handshake (we verify peer cert + hostname) + app-data"
else
  echo "  FAIL: cell 2"; cat "$TMP/s2.log"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 2a: our client  ->  openssl s_server with an Ed25519 server cert ---
echo "=== cell 2a: our client  ->  openssl s_server (Ed25519 cert) ==="
MSYS2_ARG_CONV_EXCL='/CN=' "$OPENSSL" req -x509 -newkey ed25519 -nodes \
  -keyout "$TMP/ed25519_key.pem" -out "$TMP/ed25519_cert.pem" -days 2 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
P2A=14520
ossl_server -cert "$TMP/ed25519_cert.pem" -key "$TMP/ed25519_key.pem" -tls1_3 \
  -accept $P2A -rev -naccept 1 > "$TMP/s2a.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s2a.log" && break; sleep 0.1; done
if ci_run_bounded 120 "$DRIVER" --role client --port $P2A --host localhost --ca "$TMP/ed25519_cert.pem" \
     --message "hello-cell-2a" --data-dir "$DATA_DIR"; then
  echo "  PASS: Ed25519 server cert + CertificateVerify verified + app-data"
else
  echo "  FAIL: cell 2a"; cat "$TMP/s2a.log"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 2b: our client  ->  openssl s_server with an Ed448 server cert ---
echo "=== cell 2b: our client  ->  openssl s_server (Ed448 cert) ==="
MSYS2_ARG_CONV_EXCL='/CN=' "$OPENSSL" req -x509 -newkey ed448 -nodes \
  -keyout "$TMP/ed448_key.pem" -out "$TMP/ed448_cert.pem" -days 2 \
  -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost" 2>/dev/null
P2B=14521
ossl_server -cert "$TMP/ed448_cert.pem" -key "$TMP/ed448_key.pem" -tls1_3 \
  -accept $P2B -rev -naccept 1 > "$TMP/s2b.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s2b.log" && break; sleep 0.1; done
if ci_run_bounded 120 "$DRIVER" --role client --port $P2B --host localhost --ca "$TMP/ed448_cert.pem" \
     --message "hello-cell-2b" --data-dir "$DATA_DIR"; then
  echo "  PASS: Ed448 server cert + CertificateVerify verified + app-data"
else
  echo "  FAIL: cell 2b"; cat "$TMP/s2b.log"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 3: our server  <-  openssl s_client over TLS 1.2 (hardened ECDHE+AEAD) ---
echo "=== cell 3: our server  <-  openssl s_client (TLS 1.2) ==="
P3=14503
"$DRIVER" --role server --port $P3 --data-dir "$DATA_DIR" > "$TMP/s3.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/s3.log" && break; sleep 0.1; done
# -tls1_2 pins openssl to 1.2; our dual-version server negotiates the hardened 1.2 profile
{ printf 'PING-CELL-3\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$P3 -tls1_2 \
     -CAfile "$TMP/root.pem" -servername localhost -verify_hostname localhost \
     -verify_return_error > "$TMP/c3.out" 2>"$TMP/c3.err" || true
if grep -q 'PING-CELL-3' "$TMP/c3.out"; then
  echo "  PASS: TLS 1.2 handshake (strict verify) + app-data echo"
else
  echo "  FAIL: cell 3"; cat "$TMP/s3.log" "$TMP/c3.err"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 4: our client  ->  openssl s_server over TLS 1.2 ---
echo "=== cell 4: our client  ->  openssl s_server (TLS 1.2) ==="
P4=14504
ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_2 \
  -accept $P4 -rev -naccept 1 > "$TMP/s4.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s4.log" && break; sleep 0.1; done
if ci_run_bounded 120 "$DRIVER" --role client --port $P4 --host localhost --ca "$TMP/srv_cert.pem" \
     --message "hello-cell-4" --data-dir "$DATA_DIR"; then
  echo "  PASS: TLS 1.2 handshake (we verify peer cert + hostname) + app-data"
else
  echo "  FAIL: cell 4"; cat "$TMP/s4.log"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell G12: our TLS 1.2-only client (GREASE on by default) -> openssl s_server over TLS 1.2 ---
echo "=== cell G12: our TLS 1.2-only client  ->  openssl s_server (TLS 1.2) ==="
PG=14530
ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_2 \
  -accept $PG -rev -naccept 1 > "$TMP/sg12.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/sg12.log" && break; sleep 0.1; done
if ci_run_bounded 120 "$DRIVER" --role client --port $PG --host localhost --ca "$TMP/srv_cert.pem" --tls12-only \
     --message "hello-cell-g12" --data-dir "$DATA_DIR"; then
  echo "  PASS: GREASE values in a TLS 1.2-only ClientHello are ignored (RFC 8701 3.2)"
else
  echo "  FAIL: cell G12"; cat "$TMP/sg12.log"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cells PSK1/PSK2: TLS 1.2 ECDHE_PSK over ChaCha20-Poly1305 (RFC 5489 / RFC 7905), no certificate ---
# openssl exercises only the ChaCha20 suite among our AEAD PSK suites; gated on an s_server that
# knows -psk (skipped cleanly otherwise, never a silent pass)
PSKHEX="00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
if "$OPENSSL" s_server -help 2>&1 | grep -q -- '-psk '; then
  TOTAL=$((TOTAL+2))
  echo "=== cell PSK1: our client  ->  openssl s_server -psk (TLS 1.2 ECDHE_PSK) ==="
  PP1=14531
  ossl_server -nocert -tls1_2 -psk "$PSKHEX" -psk_identity luggage \
    -cipher ECDHE-PSK-CHACHA20-POLY1305 -accept $PP1 -rev -naccept 1 > "$TMP/spsk1.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/spsk1.log" && break; sleep 0.1; done
  if ci_run_bounded 120 "$DRIVER" --role client --port $PP1 --host localhost --psk "$PSKHEX" --psk-identity luggage \
       --message "hello-cell-psk1" --data-dir "$DATA_DIR"; then
    echo "  PASS: TLS 1.2 ECDHE_PSK handshake with no certificate + app-data"
  else
    echo "  FAIL: cell PSK1"; cat "$TMP/spsk1.log"; FAILURES=$((FAILURES+1))
  fi
  reap_cell

  echo "=== cell PSK2: our server  <-  openssl s_client -psk (TLS 1.2 ECDHE_PSK) ==="
  PP2=14532
  "$DRIVER" --role server --port $PP2 --data-dir "$DATA_DIR" --psk "$PSKHEX" \
    --psk-identity luggage > "$TMP/spsk2.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/spsk2.log" && break; sleep 0.1; done
  { printf 'PING-CELL-PSK2\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$PP2 -tls1_2 \
       -psk "$PSKHEX" -psk_identity luggage -cipher ECDHE-PSK-CHACHA20-POLY1305 \
       > "$TMP/cpsk2.out" 2>"$TMP/cpsk2.err" || true
  if grep -q 'PING-CELL-PSK2' "$TMP/cpsk2.out"; then
    echo "  PASS: TLS 1.2 ECDHE_PSK handshake (openssl proves the key) + app-data echo"
  else
    echo "  FAIL: cell PSK2"; cat "$TMP/spsk2.log" "$TMP/cpsk2.err"; FAILURES=$((FAILURES+1))
  fi
  reap_cell
else
  echo "=== cells PSK1-PSK2 (TLS 1.2 ECDHE_PSK): SKIPPED (openssl s_server without -psk, 2 cells) ==="
fi

# --- Cell 5: our client (mutual TLS) -> openssl s_server over TLS 1.2 requesting a cert ---
echo "=== cell 5: our client (mutual TLS) -> openssl s_server (TLS 1.2, -Verify) ==="
P5=14505
# openssl requests + verifies a client cert against our test root; our client presents
# the EcP256 leaf. -Verify with the test leaf's key usage yields a benign purpose note
# but openssl still completes (verify return:1).
ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_2 \
  -Verify 1 -CAfile "$TMP/root.pem" -accept $P5 -rev -naccept 1 > "$TMP/s5.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s5.log" && break; sleep 0.1; done
if ci_run_bounded 120 "$DRIVER" --role client --port $P5 --host localhost --ca "$TMP/srv_cert.pem" \
     --client-cred "$DATA_DIR/Certs/EcP256Chain.txt" --message "hello-cell-5" \
     --data-dir "$DATA_DIR"; then
  echo "  PASS: TLS 1.2 mutual TLS (we present + the peer verifies our client cert)"
else
  echo "  FAIL: cell 5"; cat "$TMP/s5.log"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 6: our server (resumption)  <-  openssl s_client saving then resuming a session ---
echo "=== cell 6: our server (resumption)  <-  openssl s_client (-sess_out/-sess_in) ==="
P6=14506
# our server serves two connections over one STEK: it issues a ticket on the first and
# resumes it on the second (RFC 9846 4.7.1)
"$DRIVER" --role server --port $P6 --resume-count 1 --data-dir "$DATA_DIR" > "$TMP/s6.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/s6.log" && break; sleep 0.1; done
# connection 0: full handshake; hold open so the post-handshake NewSessionTicket arrives,
# then save the session (ticket) to disk
{ printf 'PING-6A\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$P6 -tls1_3 \
     -CAfile "$TMP/root.pem" -servername localhost -sess_out "$TMP/sess6.pem" \
     > "$TMP/c6a.out" 2>"$TMP/c6a.err" || true
# connection 1: resume with the saved session; openssl prints "Reused" iff our server
# accepted the ticket and resumed
{ printf 'PING-6B\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$P6 -tls1_3 \
     -CAfile "$TMP/root.pem" -servername localhost -sess_in "$TMP/sess6.pem" \
     > "$TMP/c6b.out" 2>"$TMP/c6b.err" || true
if grep -q 'PING-6B' "$TMP/c6b.out" && grep -qi 'Reused' "$TMP/c6b.out"; then
  echo "  PASS: our server issued a ticket and resumed it (openssl reports Reused)"
else
  echo "  FAIL: cell 6"; cat "$TMP/s6.log" "$TMP/c6b.err" "$TMP/c6b.out"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 7: our server (stapled OCSP)  <-  openssl s_client -status (RFC 6066) ---
echo "=== cell 7: our server (stapled OCSP)  <-  openssl s_client -status ==="
# our server serves the leaf+issuer chain and staples a current Good OCSP response; the
# OCSP hierarchy's own root is the trust anchor here (a separate hierarchy from cell 1's)
OCSPROOTHEX="$(grep '^root_cert=' "$DATA_DIR/Certs/OcspStapling.txt" | cut -d= -f2)"
echo -n "$OCSPROOTHEX" | unhex > "$TMP/ocsp_root.der"
"$OPENSSL" x509 -inform DER -in "$TMP/ocsp_root.der" -outform PEM -out "$TMP/ocsp_root.pem"
P7=14507
"$DRIVER" --role server --port $P7 --ocsp-staple ocsp_good --data-dir "$DATA_DIR" \
  > "$TMP/s7.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/s7.log" && break; sleep 0.1; done
# -status makes s_client send status_request and print the stapled response it received
{ printf 'PING-CELL-7\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$P7 -tls1_3 \
     -status -CAfile "$TMP/ocsp_root.pem" -servername localhost \
     -verify_hostname localhost -verify_return_error > "$TMP/c7.out" 2>"$TMP/c7.err" || true
# require both the app-data echo (strict verify held) and a stapled successful OCSP response
if grep -q 'PING-CELL-7' "$TMP/c7.out" && \
   grep -q 'OCSP Response Status: successful' "$TMP/c7.out"; then
  echo "  PASS: handshake (strict verify) + a stapled successful OCSP response"
else
  echo "  FAIL: cell 7"; cat "$TMP/s7.log" "$TMP/c7.err" "$TMP/c7.out"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 8: our client (TLS 1.2 resumption)  ->  openssl s_server ---
echo "=== cell 8: our client (TLS 1.2 resumption)  ->  openssl s_server ==="
# our client makes two connections over one session cache; the second resumes the first
# (RFC 5077 tickets). This exercises the ec_point_formats offer a strict server needs to
# negotiate ECDHE at all on the resumed ClientHello. The EC server cert from cell 2 is reused.
P8=14508
ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_2 \
  -accept $P8 -rev -naccept 2 > "$TMP/s8.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s8.log" && break; sleep 0.1; done
if ci_run_bounded 120 "$DRIVER" --role client --port $P8 --host localhost --ca "$TMP/srv_cert.pem" \
     --resume-count 1 --message "hello-cell-8" --data-dir "$DATA_DIR"; then
  echo "  PASS: TLS 1.2 client resumption (two connections, the second resumed)"
else
  echo "  FAIL: cell 8"; cat "$TMP/s8.log"; FAILURES=$((FAILURES+1))
fi
reap_cell

# --- Cell 9: our client (revocation)  ->  openssl s_server stapling a REVOKED response ---
# The good-path cell 7 has openssl (as client) read our staple; this is the reject path with a
# foreign encoder: openssl (as server) staples the committed ocsp_revoked vector, and our
# client - offering status_request - must abort with certificate_revoked(44). Gated on an
# openssl whose s_server supports -status_file (skipped cleanly otherwise).
echo "=== cell 9: our client (revocation)  ->  openssl s_server -status_file (revoked) ==="
if "$OPENSSL" s_server -help 2>&1 | grep -q 'status_file'; then
  TOTAL=$((TOTAL+1))
  # materialise the OCSP hierarchy's leaf, issuer, leaf key, root and the revoked response.
  # -cert carries only the leaf and -cert_chain the issuer: a combined -cert file makes openssl
  # send the leaf alone (it cannot build the chain without the root), which our client rejects
  # as unknown_ca before ever reaching the staple.
  for f in leaf_cert issuer_cert root_cert; do
    H="$(grep "^${f}=" "$DATA_DIR/Certs/OcspStapling.txt" | cut -d= -f2)"
    echo -n "$H" | unhex > "$TMP/o_${f}.der"
    "$OPENSSL" x509 -inform DER -in "$TMP/o_${f}.der" -outform PEM -out "$TMP/o_${f}.pem"
  done
  LKHEX="$(grep '^leaf_key=' "$DATA_DIR/Certs/OcspStapling.txt" | cut -d= -f2)"
  echo -n "$LKHEX" | unhex > "$TMP/o_leaf_key.der"
  "$OPENSSL" pkey -inform DER -in "$TMP/o_leaf_key.der" -out "$TMP/o_leaf_key.pem"
  REVHEX="$(grep '^ocsp_revoked=' "$DATA_DIR/Certs/OcspStapling.txt" | cut -d= -f2)"
  echo -n "$REVHEX" | unhex > "$TMP/ocsp_revoked.der"
  P9=14509
  # -rev keeps s_server out of its interactive stdin-relay mode (which would close each
  # connection at EOF under CI); -status_file staples the revoked response on status_request
  ossl_server -cert "$TMP/o_leaf_cert.pem" -key "$TMP/o_leaf_key.pem" \
    -cert_chain "$TMP/o_issuer_cert.pem" -tls1_3 -rev -status_file "$TMP/ocsp_revoked.der" \
    -accept $P9 -naccept 1 > "$TMP/s9.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s9.log" && break; sleep 0.1; done
  # --expect-reject 44 inverts the driver's success: 0 iff the handshake aborts with that alert
  if ci_run_bounded 120 "$DRIVER" --role client --port $P9 --host localhost --ca "$TMP/o_root_cert.pem" \
       --request-ocsp --revocation-posture soft --expect-reject 44 \
       --data-dir "$DATA_DIR" > "$TMP/c9.out" 2>&1; then
    echo "  PASS: our client rejected a foreign-stapled revoked response (certificate_revoked)"
  else
    echo "  FAIL: cell 9"; cat "$TMP/s9.log" "$TMP/c9.out"; FAILURES=$((FAILURES+1))
  fi
  reap_cell
else
  echo "  SKIPPED: openssl s_server has no -status_file (cell 9)"
fi

# --- PQ hybrid cells (X25519MLKEM768): version-gated on openssl >= 3.5 -------------
# These prove the handshake shapes the client's key_shares produce against a real peer:
# direct (hybrid leading), HRR-induced (classical leading, peer insists on the hybrid), and
# a leading hybrid with its classical share, which no peer needs an HRR for. They reuse
# cell 1's root.pem and cell 2's srv_cert/srv_key.
if [ "$HYBRID_OK" -eq 1 ]; then
  TOTAL=$((TOTAL+6))

  # --- Cell H1: our server  <-  openssl s_client -groups X25519MLKEM768 (direct) ---
  echo "=== cell H1: our server  <-  openssl s_client (X25519MLKEM768) ==="
  PH1=14591
  "$DRIVER" --role server --port $PH1 --groups X25519MLKEM768 --data-dir "$DATA_DIR" > "$TMP/sh1.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/sh1.log" && break; sleep 0.1; done
  { printf 'PING-CELL-H1\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$PH1 -tls1_3 \
       -groups X25519MLKEM768 -CAfile "$TMP/root.pem" -servername localhost \
       -verify_hostname localhost -verify_return_error > "$TMP/ch1.out" 2>"$TMP/ch1.err" || true
  if grep -q 'PING-CELL-H1' "$TMP/ch1.out"; then
    echo "  PASS: our server selected X25519MLKEM768 (strict verify) + app-data echo"
  else
    echo "  FAIL: cell H1"; cat "$TMP/sh1.log" "$TMP/ch1.err"; FAILURES=$((FAILURES+1))
  fi
  reap_cell

  # --- Cell H2: our client (direct)  ->  openssl s_server -groups X25519MLKEM768 ---
  echo "=== cell H2: our client (direct)  ->  openssl s_server (X25519MLKEM768) ==="
  PH2=14592
  ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_3 \
    -groups X25519MLKEM768 -accept $PH2 -rev -naccept 1 > "$TMP/sh2.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/sh2.log" && break; sleep 0.1; done
  # our client offers only the hybrid, so it key-shares it directly (no HRR)
  if ci_run_bounded 120 "$DRIVER" --role client --port $PH2 --host localhost --ca "$TMP/srv_cert.pem" \
       --groups X25519MLKEM768 --expect-group X25519MLKEM768 --expect-no-hrr \
       --message "hello-cell-h2" --data-dir "$DATA_DIR"; then
    echo "  PASS: our client key-shared the hybrid directly (no HRR) + app-data"
  else
    echo "  FAIL: cell H2"; cat "$TMP/sh2.log"; FAILURES=$((FAILURES+1))
  fi
  reap_cell

  # --- Cell H3: our client (classical key_share first)  ->  hybrid-only s_server = HRR ---
  echo "=== cell H3: our client (HRR)  ->  openssl s_server (X25519MLKEM768) ==="
  PH3=14593
  ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_3 \
    -groups X25519MLKEM768 -accept $PH3 -rev -naccept 1 > "$TMP/sh3.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/sh3.log" && break; sleep 0.1; done
  # our client key-shares X25519 first but also offers the hybrid; the hybrid-only server
  # answers with a HelloRetryRequest for X25519MLKEM768 and the retried CH completes on it
  if ci_run_bounded 120 "$DRIVER" --role client --port $PH3 --host localhost --ca "$TMP/srv_cert.pem" \
       --groups X25519,X25519MLKEM768 --expect-group X25519MLKEM768 --expect-hrr \
       --message "hello-cell-h3" --data-dir "$DATA_DIR"; then
    echo "  PASS: HelloRetryRequest drove our client onto the hybrid + app-data"
  else
    echo "  FAIL: cell H3"; cat "$TMP/sh3.log"; FAILURES=$((FAILURES+1))
  fi
  reap_cell

  # --- Cells H4-H6: our hybrid-led client, which also key-shares X25519 -----------------
  # H4: an X25519-only peer; H5: a peer on its default groups, which takes the hybrid;
  # H6: a peer enforcing its own order, X25519 first in one preference tuple, which takes the
  # X25519 share. None of them needs a HelloRetryRequest.
  for CELL in "H4 14610 X25519 X25519" "H5 14611 default X25519MLKEM768" \
              "H6 14612 X25519:X25519MLKEM768 X25519 -serverpref"; do
    read -r NAME PORT PEER_GROUPS EXPECTED PREF <<< "$CELL"
    echo "=== cell $NAME: our client  ->  openssl s_server (groups: $PEER_GROUPS) ==="
    GROUP_ARGS=()
    [ "$PEER_GROUPS" = default ] || GROUP_ARGS=(-groups "$PEER_GROUPS" $PREF)
    ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_3 \
      ${GROUP_ARGS[@]+"${GROUP_ARGS[@]}"} -accept $PORT -rev -naccept 1 > "$TMP/s$NAME.log" 2>&1 &
    for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s$NAME.log" && break; sleep 0.1; done
    if ci_run_bounded 120 "$DRIVER" --role client --port $PORT --host localhost --ca "$TMP/srv_cert.pem" \
         --groups X25519MLKEM768,X25519 --expect-group "$EXPECTED" --expect-no-hrr \
         --message "hello-cell-$NAME" --data-dir "$DATA_DIR"; then
      echo "  PASS: negotiated $EXPECTED with no HelloRetryRequest + app-data"
    else
      echo "  FAIL: cell $NAME"; cat "$TMP/s$NAME.log"; FAILURES=$((FAILURES+1))
    fi
    reap_cell
  done
else
  echo "=== cells H1-H6 (X25519MLKEM768): SKIPPED (openssl < 3.5, 6 cells) ==="
fi

# --- PQ hybrid cells (SecP256r1MLKEM768, RFC 10024): the P-256 twin of H1-H3 -------
if [ "$PHYBRID_OK" -eq 1 ]; then
  TOTAL=$((TOTAL+3))

  # --- Cell P1: our server  <-  openssl s_client -groups SecP256r1MLKEM768 (direct) ---
  echo "=== cell P1: our server  <-  openssl s_client (SecP256r1MLKEM768) ==="
  PP1=14594
  "$DRIVER" --role server --port $PP1 --groups SecP256r1MLKEM768 --data-dir "$DATA_DIR" > "$TMP/sp1.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/sp1.log" && break; sleep 0.1; done
  { printf 'PING-CELL-P1\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$PP1 -tls1_3 \
       -groups SecP256r1MLKEM768 -CAfile "$TMP/root.pem" -servername localhost \
       -verify_hostname localhost -verify_return_error > "$TMP/cp1.out" 2>"$TMP/cp1.err" || true
  if grep -q 'PING-CELL-P1' "$TMP/cp1.out"; then
    echo "  PASS: our server selected SecP256r1MLKEM768 (strict verify) + app-data echo"
  else
    echo "  FAIL: cell P1"; cat "$TMP/sp1.log" "$TMP/cp1.err"; FAILURES=$((FAILURES+1))
  fi
  reap_cell

  # --- Cell P2: our client (direct)  ->  openssl s_server -groups SecP256r1MLKEM768 ---
  echo "=== cell P2: our client (direct)  ->  openssl s_server (SecP256r1MLKEM768) ==="
  PP2=14595
  ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_3 \
    -groups SecP256r1MLKEM768 -accept $PP2 -rev -naccept 1 > "$TMP/sp2.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/sp2.log" && break; sleep 0.1; done
  if ci_run_bounded 120 "$DRIVER" --role client --port $PP2 --host localhost --ca "$TMP/srv_cert.pem" \
       --groups SecP256r1MLKEM768 --expect-group SecP256r1MLKEM768 --expect-no-hrr \
       --message "hello-cell-p2" --data-dir "$DATA_DIR"; then
    echo "  PASS: our client key-shared the P-256 hybrid directly (no HRR) + app-data"
  else
    echo "  FAIL: cell P2"; cat "$TMP/sp2.log"; FAILURES=$((FAILURES+1))
  fi
  reap_cell

  # --- Cell P3: our client (classical key_share first)  ->  hybrid-only s_server = HRR ---
  echo "=== cell P3: our client (HRR)  ->  openssl s_server (SecP256r1MLKEM768) ==="
  PP3=14596
  ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_3 \
    -groups SecP256r1MLKEM768 -accept $PP3 -rev -naccept 1 > "$TMP/sp3.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/sp3.log" && break; sleep 0.1; done
  if ci_run_bounded 120 "$DRIVER" --role client --port $PP3 --host localhost --ca "$TMP/srv_cert.pem" \
       --groups X25519,SecP256r1MLKEM768 --expect-group SecP256r1MLKEM768 --expect-hrr \
       --message "hello-cell-p3" --data-dir "$DATA_DIR"; then
    echo "  PASS: HelloRetryRequest drove our client onto the P-256 hybrid + app-data"
  else
    echo "  FAIL: cell P3"; cat "$TMP/sp3.log"; FAILURES=$((FAILURES+1))
  fi
  reap_cell
else
  echo "=== cells P1-P3 (SecP256r1MLKEM768): SKIPPED (openssl without the group, 3 cells) ==="
fi

# --- ECH cells (RFC 9849): gated on an openssl that supports Encrypted Client Hello -----
# Prove ECH interop in BOTH directions against a real peer. One key pair openssl generates
# serves both sides: its PEM carries the HPKE private key (our server / openssl -ech_key) and
# the ECHConfigList (our client / openssl -ech_config_list). Each side asserts it saw ECH
# accepted - not a silent GREASE or shared-mode reject.
ECH_OK=0
if "$OPENSSL" s_client -help 2>&1 | grep -q 'ech_config_list' && \
   "$OPENSSL" s_server -help 2>&1 | grep -q 'ech_key'; then
  ECH_OK=1
fi
if [ "$ECH_OK" -eq 1 ]; then
  TOTAL=$((TOTAL+2))
  echo "ech:     supported (E-cells enabled)"
  "$OPENSSL" ech -public_name cover.example -out "$TMP/ech.pem" >/dev/null 2>&1
  # the base64 ECHConfigList is the ECHCONFIG PEM block body, flattened to one line
  awk '/-BEGIN ECHCONFIG-/{f=1;next} /-END ECHCONFIG-/{f=0} f' "$TMP/ech.pem" \
    | tr -d '\r\n' > "$TMP/echconfig.b64"

  # --- Cell E1: our server (ECH key store)  <-  openssl s_client (ECH) ---
  echo "=== cell E1: our server  <-  openssl s_client (ECH) ==="
  PE1=14571
  "$DRIVER" --role server --port $PE1 --ech-key "$TMP/ech.pem" --data-dir "$DATA_DIR" \
    > "$TMP/se1.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/se1.log" && break; sleep 0.1; done
  # s_client sends ECH: the outer SNI is the public_name, the real (inner) SNI is localhost,
  # which our server recovers on a successful decrypt and serves the localhost cert for
  { printf 'PING-ECH-1\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$PE1 -tls1_3 \
       -ech_config_list "$(cat "$TMP/echconfig.b64")" -CAfile "$TMP/root.pem" \
       -servername localhost -verify_hostname localhost -verify_return_error \
       > "$TMP/ce1.out" 2>"$TMP/ce1.err" || true
  # require the app-data echo (strict verify against the inner name held) AND our server
  # reporting it accepted ECH (a shared-mode reject would have served no localhost cert)
  if grep -q 'PING-ECH-1' "$TMP/ce1.out" && grep -q 'ech-status: accepted' "$TMP/se1.log"; then
    echo "  PASS: our server accepted ECH + app-data echo (inner SNI recovered)"
  else
    echo "  FAIL: cell E1"; cat "$TMP/se1.log" "$TMP/ce1.err" "$TMP/ce1.out"; FAILURES=$((FAILURES+1))
  fi
  reap_cell

  # --- Cell E2: our client (ECH)  ->  openssl s_server (ECH key) ---
  echo "=== cell E2: our client (ECH)  ->  openssl s_server ==="
  PE2=14572
  ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_3 \
    -ech_key "$TMP/ech.pem" -accept $PE2 -rev -naccept 1 > "$TMP/se2.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/se2.log" && break; sleep 0.1; done
  # our client seals the inner ClientHello (real SNI localhost) under the ECHConfigList; openssl
  # decrypts with the matching key and serves its localhost cert, which our client verifies
  if ci_run_bounded 120 "$DRIVER" --role client --port $PE2 --host localhost --ca "$TMP/srv_cert.pem" \
       --ech-config "$TMP/echconfig.b64" --message "hello-ech-2" --data-dir "$DATA_DIR" \
       > "$TMP/ce2.out" 2>&1; then
    ECH2_OK=1
  else
    ECH2_OK=0
  fi
  if [ "$ECH2_OK" -eq 1 ] && grep -q 'ech-status: accepted' "$TMP/ce2.out"; then
    echo "  PASS: our client's ECH was accepted by openssl + app-data"
  else
    echo "  FAIL: cell E2"; cat "$TMP/se2.log" "$TMP/ce2.out"; FAILURES=$((FAILURES+1))
  fi
  reap_cell
else
  echo "=== cells E1-E2 (ECH): SKIPPED (openssl without ECH support, 2 cells) ==="
fi

# --- Certificate-compression cells (RFC 8879): mutual TLS, both roles, against a real peer ---
# BoGo has no client-certificate compression test in either direction, so these prove it. They
# assert on the openssl trace message names, since an uncompressed exchange would otherwise pass
# vacuously. Gated on a capability probe: openssl must have ssl-trace (-trace) and advertise
# compress_certificate (built with zlib/brotli/zstd); anything less skips with a logged count.
COMP_OK=0
PP=14590
"$DRIVER" --role server --port $PP --data-dir "$DATA_DIR" > "$TMP/spc.log" 2>&1 &
for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/spc.log" && break; sleep 0.1; done
{ printf 'PING\n'; sleep 1; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$PP -tls1_3 -trace \
  -CAfile "$TMP/root.pem" -servername localhost > "$TMP/cpc.out" 2>&1 || true
reap_cell
if grep -qi 'compress_certificate' "$TMP/cpc.out"; then
  COMP_OK=1
  echo "compress: compress_certificate advertised (C-cells enabled)"
else
  echo "compress: this openssl has no -trace or no certificate compression (C-cells skipped)"
fi

if [ "$COMP_OK" -eq 1 ]; then
  TOTAL=$((TOTAL+2))
  # --- Cell C1: our client (mutual TLS)  ->  openssl s_server requesting a client certificate ---
  echo "=== cell C1: our client (mTLS, zlib)  ->  openssl s_server ==="
  PC1=14597
  ossl_server -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_3 \
    -Verify 1 -CAfile "$TMP/root.pem" -trace -accept $PC1 -rev -naccept 1 > "$TMP/sc1.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/sc1.log" && break; sleep 0.1; done
  if ci_run_bounded 120 "$DRIVER" --role client --port $PC1 --host localhost --ca "$TMP/srv_cert.pem" \
       --client-cred "$DATA_DIR/Certs/EcP256Chain.txt" --message "hello-cell-c1" \
       --data-dir "$DATA_DIR"; then
    C1_OK=1
  else
    C1_OK=0
  fi
  # the peer's CertificateRequest advertised compress_certificate and it received (and accepted)
  # a CompressedCertificate from our client, and its own Certificate went out compressed too
  if [ "$C1_OK" -eq 1 ] && grep -q 'compress_certificate' "$TMP/sc1.log" \
     && grep -q 'CompressedCertificate' "$TMP/sc1.log"; then
    echo "  PASS: client certificate compressed and accepted by openssl (trace-asserted)"
  else
    echo "  FAIL: cell C1"; cat "$TMP/sc1.log"; FAILURES=$((FAILURES+1))
  fi
  reap_cell

  # --- Cell C2: our server (client auth required)  <-  openssl s_client with a client certificate ---
  echo "=== cell C2: our server (mTLS, zlib)  <-  openssl s_client ==="
  PC2=14598
  # the client certificate comes from the client-auth chain, whose leaf carries the clientAuth
  # purpose our server's role-aware verifier requires
  CLEAF="$(grep '^leaf_cert=' "$DATA_DIR/Certs/ClientAuthChain.txt" | cut -d= -f2)"
  CKEY="$(grep '^leaf_key=' "$DATA_DIR/Certs/ClientAuthChain.txt" | cut -d= -f2)"
  CROOT="$(grep '^root_cert=' "$DATA_DIR/Certs/ClientAuthChain.txt" | cut -d= -f2)"
  echo -n "$CROOT" | unhex > "$TMP/cli_root.der"
  "$OPENSSL" x509 -inform DER -in "$TMP/cli_root.der" -outform PEM -out "$TMP/cli_root.pem"
  echo -n "$CLEAF" | unhex > "$TMP/cli_leaf.der"
  "$OPENSSL" x509 -inform DER -in "$TMP/cli_leaf.der" -outform PEM -out "$TMP/cli_cert.pem"
  echo -n "$CKEY" | unhex > "$TMP/cli_key.der"
  "$OPENSSL" pkey -inform DER -in "$TMP/cli_key.der" -outform PEM -out "$TMP/cli_key.pem" 2>/dev/null \
    || "$OPENSSL" ec -inform DER -in "$TMP/cli_key.der" -outform PEM -out "$TMP/cli_key.pem"
  "$DRIVER" --role server --port $PC2 --data-dir "$DATA_DIR" --client-auth required \
    --client-ca "$TMP/cli_root.pem" > "$TMP/sc2.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/sc2.log" && break; sleep 0.1; done
  { printf 'PING-CELL-C2\n'; sleep 2; } | ci_run_bounded 60 "$OPENSSL" s_client -connect 127.0.0.1:$PC2 -tls1_3 \
       -cert "$TMP/cli_cert.pem" -key "$TMP/cli_key.pem" -CAfile "$TMP/root.pem" \
       -servername localhost -verify_hostname localhost -verify_return_error -trace \
       > "$TMP/cc2.out" 2>"$TMP/cc2.err" || true
  # the ping round-trips, our CertificateRequest advertised compress_certificate, and openssl
  # both sent and received a CompressedCertificate
  if grep -q 'PING-CELL-C2' "$TMP/cc2.out" && grep -q 'compress_certificate' "$TMP/cc2.out" \
     && [ "$(grep -c 'CompressedCertificate' "$TMP/cc2.out")" -ge 2 ]; then
    echo "  PASS: our server advertised, decompressed the client's, and sent a compressed one"
  else
    echo "  FAIL: cell C2"; cat "$TMP/sc2.log" "$TMP/cc2.err"; FAILURES=$((FAILURES+1))
  fi
  reap_cell
else
  echo "=== cells C1-C2 (certificate compression): SKIPPED (openssl without trace or compression, 2 cells) ==="
fi

# --- TLS 1.2 renegotiation cells: a HelloRequest to our client, a renegotiation ClientHello to our server ---
# s_server's stdin is a command channel: a lone 'r' sends a HelloRequest and any other line goes out as
# application data, so relayed lines start with hr- (a leading q Q r R P S k K c would run as a command).
# Its -msg trace is flushed per message, so each command waits for its effect in the trace.
# A native Windows openssl cannot poll stdin, so there the cells use Git's MSYS build, which can.
RENEG_OPENSSL="$OPENSSL"
RENEG_SKIP=""
case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*)
    RENEG_OPENSSL=/usr/bin/openssl
    if [ ! -x "$RENEG_OPENSSL" ]; then
      RENEG_SKIP="no MSYS openssl"
    elif ! "$RENEG_OPENSSL" version -a 2>/dev/null | grep -qi '^platform: *\(msys\|cygwin\)'; then
      RENEG_SKIP="$RENEG_OPENSSL is not an MSYS build"
    else
      case "$("$RENEG_OPENSSL" version 2>/dev/null)" in
        OpenSSL\ [3-9].* | OpenSSL\ [1-9][0-9].*) : ;;
        *) RENEG_SKIP="$RENEG_OPENSSL is older than 3.x" ;;
      esac
    fi ;;
esac
RENEG_HELLO_REQUEST='>>> TLS 1.2, Handshake .*HelloRequest'
RENEG_CLIENT_HELLO_IN='<<< .*Handshake .*ClientHello'

# the number of lines of a log that match a pattern
reneg_count() { # <log> <pattern>
  grep -c -- "$2" "$1" || true
}

# waits until a log holds <count> matching lines; fails when the process dies or the wait runs out
reneg_await() { # <log> <pattern> <count> <pid>
  local _
  for _ in $(seq 1 200); do
    [ "$(reneg_count "$1" "$2")" -ge "$3" ] && return 0
    kill -0 "$4" 2>/dev/null || { [ "$(reneg_count "$1" "$2")" -ge "$3" ]; return; }
    sleep 0.05
  done
  return 1
}

# the driver's first line, then the HelloRequests one at a time, then the relayed line
reneg_send_commands() { # <s_server log> <driver pid> <hello-requests> <line relayed afterwards or empty>
  local i
  reneg_await "$1" 'hr-ping' 1 "$2" || return 1
  for i in $(seq 1 "$3"); do
    echo r >&3
    reneg_await "$1" "$RENEG_HELLO_REQUEST" "$i" "$2" || return 1
  done
  [ -z "$4" ] || echo "$4" >&3
}

reneg_client_cell() { # <cell> <port> <hello-requests> <line relayed afterwards or empty> <driver args...>
  local cell="$1" port="$2" count="$3" relay="$4" driver_pid
  shift 4
  mkfifo "$TMP/$cell.in"
  exec 3<>"$TMP/$cell.in"
  "$RENEG_OPENSSL" s_server -4 -cert "$TMP/srv_cert.pem" -key "$TMP/srv_key.pem" -tls1_2 -msg \
    -accept "$port" -naccept 1 <&3 3>&- > "$TMP/s$cell.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'ACCEPT' "$TMP/s$cell.log" && break; sleep 0.1; done
  ci_run_bounded 30 "$DRIVER" --role client --port "$port" --host localhost --ca "$TMP/srv_cert.pem" \
    --message hr-ping --data-dir "$DATA_DIR" "$@" 3>&- > "$TMP/c$cell.out" 2>&1 &
  driver_pid=$!
  reneg_send_commands "$TMP/s$cell.log" "$driver_pid" "$count" "$relay" || kill "$driver_pid" 2>/dev/null || true
  RENEG_RC=0
  wait "$driver_pid" || RENEG_RC=$?
  exec 3>&-
  reap_cell
}

# the HelloRequests were ignored: the reply arrived, one ClientHello, no alert but close_notify
reneg_ignored() { # <cell> <hello-requests>
  local log="$TMP/s$1.log" stray
  stray="$(grep '<<< TLS 1.2, Alert' "$log" | grep -v 'warning close_notify' || true)"
  [ "$RENEG_RC" -eq 0 ] && grep -q '^hr-reply' "$log" && [ -z "$stray" ] \
    && [ "$(reneg_count "$log" "$RENEG_HELLO_REQUEST")" -eq "$2" ] \
    && [ "$(reneg_count "$log" "$RENEG_CLIENT_HELLO_IN")" -eq 1 ]
}

if [ -z "$RENEG_SKIP" ]; then
  TOTAL=$((TOTAL+4))
  echo "renegotiation cells use: $RENEG_OPENSSL"
  "$RENEG_OPENSSL" version -a

  # --- Cell R1: our client  ->  openssl s_server sending one HelloRequest ---
  echo "=== cell R1: our client ignores a HelloRequest  ->  openssl s_server (TLS 1.2) ==="
  PR1=14540
  reneg_client_cell R1 $PR1 1 hr-after --await-line hr-after --reply hr-reply
  if reneg_ignored R1 1; then
    echo "  PASS: the HelloRequest was ignored (no alert) and the connection carried data both ways"
  else
    echo "  FAIL: cell R1"; cat "$TMP/sR1.log" "$TMP/cR1.out"; FAILURES=$((FAILURES+1))
  fi

  # --- Cell R2: 32 HelloRequests in a row, the most our client accepts ---
  echo "=== cell R2: our client  ->  openssl s_server sending 32 HelloRequests (TLS 1.2) ==="
  PR2=14541
  reneg_client_cell R2 $PR2 32 hr-after --await-line hr-after --reply hr-reply
  if reneg_ignored R2 32; then
    echo "  PASS: 32 HelloRequests were ignored and the connection carried data both ways"
  else
    echo "  FAIL: cell R2"; cat "$TMP/sR2.log" "$TMP/cR2.out"; FAILURES=$((FAILURES+1))
  fi

  # --- Cell R3: a 33rd HelloRequest in a row ends the connection ---
  echo "=== cell R3: our client  ->  openssl s_server sending 33 HelloRequests (TLS 1.2) ==="
  PR3=14542
  reneg_client_cell R3 $PR3 33 "" --expect-read-alert 10
  if [ "$RENEG_RC" -eq 0 ] && [ "$(reneg_count "$TMP/sR3.log" "$RENEG_HELLO_REQUEST")" -eq 33 ] \
     && grep -q '<<< TLS 1.2, Alert \[length 0002\], fatal unexpected_message' "$TMP/sR3.log"; then
    echo "  PASS: the 33rd HelloRequest in a row ended the connection with fatal unexpected_message"
  else
    echo "  FAIL: cell R3"; cat "$TMP/sR3.log" "$TMP/cR3.out"; FAILURES=$((FAILURES+1))
  fi

  # --- Cell R4: our server  <-  openssl s_client renegotiating ---
  echo "=== cell R4: our server  <-  openssl s_client renegotiating (TLS 1.2) ==="
  PR4=14543
  "$DRIVER" --role server --port $PR4 --data-dir "$DATA_DIR" > "$TMP/sR4.log" 2>&1 &
  for _ in $(seq 1 100); do grep -q 'listening on' "$TMP/sR4.log" && break; sleep 0.1; done
  # 'R' makes s_client start a renegotiation; RENEGOTIATING on its output proves it did
  RENEG_ALERT='<<< TLS 1.2, Alert \[length 0002\], fatal no_renegotiation'
  mkfifo "$TMP/R4.in"
  ci_run_bounded 60 "$RENEG_OPENSSL" s_client -connect 127.0.0.1:$PR4 -tls1_2 -msg \
       -CAfile "$TMP/root.pem" -servername localhost -verify_hostname localhost -verify_return_error \
       < "$TMP/R4.in" > "$TMP/cR4.out" 2>"$TMP/cR4.err" &
  RENEG_PID=$!
  exec 3>"$TMP/R4.in"
  echo hr-ping >&3
  if reneg_await "$TMP/cR4.out" '^hr-ping' 1 "$RENEG_PID"; then
    echo R >&3
    reneg_await "$TMP/cR4.out" "$RENEG_ALERT" 1 "$RENEG_PID" || true
  fi
  exec 3>&-
  wait "$RENEG_PID" || true
  if grep -q '^hr-ping' "$TMP/cR4.out" && grep -q 'RENEGOTIATING' "$TMP/cR4.out" "$TMP/cR4.err" \
     && [ "$(reneg_count "$TMP/cR4.out" '>>> .*ClientHello')" -eq 2 ] \
     && grep -q "$RENEG_ALERT" "$TMP/cR4.out"; then
    echo "  PASS: our server answered the renegotiation ClientHello with fatal no_renegotiation"
  else
    echo "  FAIL: cell R4"; cat "$TMP/sR4.log" "$TMP/cR4.err" "$TMP/cR4.out"; FAILURES=$((FAILURES+1))
  fi
  reap_cell
else
  echo "=== cells R1-R4 (TLS 1.2 renegotiation): SKIPPED ($RENEG_SKIP, 4 cells) ==="
fi

echo "=== openssl matrix: $((TOTAL-FAILURES))/$TOTAL cells passed ==="
[ "$FAILURES" -eq 0 ]

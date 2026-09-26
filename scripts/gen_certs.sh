#!/usr/bin/env bash
# Generate test PKI for every evaluated server-authentication algorithm.
# Requires OpenSSL >= 3.5 (native ML-DSA / SLH-DSA). Usage: scripts/gen_certs.sh [outdir]
set -euo pipefail
OPENSSL="${OPENSSL:-openssl}"
OUT="${1:-certs}"
"$OPENSSL" version | grep -Eq 'OpenSSL 3\.([5-9]|[1-9][0-9])' || { echo "need OpenSSL >= 3.5, got: $("$OPENSSL" version)"; exit 1; }
mkdir -p "$OUT"
SAN="subjectAltName=DNS:localhost,IP:127.0.0.1"

genkey () {  # alg -> keyfile
  case "$1" in
    rsa-2048)   "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$2" 2>/dev/null ;;
    rsa-3072)   "$OPENSSL" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$2" 2>/dev/null ;;
    ecdsa-p256) "$OPENSSL" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$2" ;;
    ed25519)    "$OPENSSL" genpkey -algorithm ED25519 -out "$2" ;;
    mldsa44)    "$OPENSSL" genpkey -algorithm ML-DSA-44 -out "$2" ;;
    mldsa65)    "$OPENSSL" genpkey -algorithm ML-DSA-65 -out "$2" ;;
    mldsa87)    "$OPENSSL" genpkey -algorithm ML-DSA-87 -out "$2" ;;
    slhdsa128f) "$OPENSSL" genpkey -algorithm SLH-DSA-SHA2-128f -out "$2" ;;
    slhdsa128s) "$OPENSSL" genpkey -algorithm SLH-DSA-SHA2-128s -out "$2" ;;
    *) echo "unknown alg $1"; exit 1 ;;
  esac
}

for ALG in ${ALGS:-rsa-2048 ecdsa-p256 ed25519 mldsa44 mldsa65 mldsa87 slhdsa128f slhdsa128s}; do
  D="$OUT/$ALG"; mkdir -p "$D"
  genkey "$ALG" "$D/ca.key"
  "$OPENSSL" req -x509 -new -key "$D/ca.key" -out "$D/ca.crt" -days 825 -subj "/CN=PQProxy Test Root $ALG" \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  genkey "$ALG" "$D/server.key"
  "$OPENSSL" req -new -key "$D/server.key" -out "$D/server.csr" -subj "/CN=localhost" 2>/dev/null
  "$OPENSSL" x509 -req -in "$D/server.csr" -CA "$D/ca.crt" -CAkey "$D/ca.key" -CAcreateserial \
      -out "$D/server.crt" -days 397 -extfile <(printf "%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" "$SAN") 2>/dev/null
  "$OPENSSL" x509 -in "$D/server.crt" -outform DER -out "$D/server.der"
  "$OPENSSL" x509 -in "$D/ca.crt" -outform DER -out "$D/ca.der"
  rm -f "$D/server.csr" "$D"/*.srl
  printf "%-12s leaf=%6d B  root=%6d B\n" "$ALG" "$(wc -c < "$D/server.der" | tr -d " ")" "$(wc -c < "$D/ca.der" | tr -d " ")"
done

# Legacy backend (classical RSA, TLS 1.2 capable) and the proxy's client cert for backend mTLS
L="$OUT/legacy"; mkdir -p "$L"
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout "$L/ca.key" -out "$L/ca.crt" -days 825 -subj "/CN=Legacy Internal CA" \
   -addext "basicConstraints=critical,CA:TRUE" 2>/dev/null
for N in backend proxy-client; do
  "$OPENSSL" req -new -newkey rsa:2048 -nodes -keyout "$L/$N.key" -out "$L/$N.csr" -subj "/CN=$N" 2>/dev/null
  EXT="basicConstraints=CA:FALSE"; [ "$N" = backend ] && EXT="$EXT
$SAN
extendedKeyUsage=serverAuth" || EXT="$EXT
extendedKeyUsage=clientAuth"
  "$OPENSSL" x509 -req -in "$L/$N.csr" -CA "$L/ca.crt" -CAkey "$L/ca.key" -CAcreateserial -out "$L/$N.crt" -days 397 \
     -extfile <(printf "%s\n" "$EXT") 2>/dev/null
  rm -f "$L/$N.csr"
done
rm -f "$L"/*.srl
echo "legacy PKI in $L"

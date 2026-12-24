#!/bin/sh
# Generate the self-signed TLS cert/key pair for the interactsh service (E2d,
# PLAN §8.6). The server runs with -skip-acme and serves these files for its
# HTTPS + upload endpoints. Idempotent: skips when the pair already exists.
#
# Usage: sh infra/interactsh/gen-tls.sh [cert_dir]
set -eu
CERT_DIR="${1:-$(dirname "$0")/certs}"
mkdir -p "$CERT_DIR"
if [ -s "$CERT_DIR/interactsh.crt" ] && [ -s "$CERT_DIR/interactsh.key" ]; then
    echo "interactsh: certs already present in $CERT_DIR — skipping"
    exit 0
fi
openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -keyout "$CERT_DIR/interactsh.key" \
    -out "$CERT_DIR/interactsh.crt" \
    -subj "/CN=interactsh" \
    -addext "subjectAltName=DNS:oast.argus.internal,DNS:interactsh,DNS:localhost,IP:127.0.0.1"
echo "interactsh: generated self-signed pair in $CERT_DIR"
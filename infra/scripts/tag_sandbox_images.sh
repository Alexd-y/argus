#!/usr/bin/env bash
# Tag the built sandbox image under every image reference used by the
# signed tool catalog (backend/config/tools/*.yaml).
#
# The catalog ships six per-category references
# (argus-kali-{web,recon,cloud,network,browser,binary}:latest), but the
# repo builds a single image (infra/Dockerfile.sandbox -> argus-sandbox:latest).
# Without these tags the daemon rejects ephemeral sandbox containers:
#   docker: Error response from daemon: denied: requested access to the
#   resource is denied.            (exit 125 — failed docker.io pull)
# which is exactly how every chain/signed-tool step failed on the lab host
# (scan 931c4288: 8x job_failed, exit_code 125, ~0.23s each).
#
# Idempotent — re-run after every sandbox image rebuild:
#   podman compose build sandbox && infra/scripts/tag_sandbox_images.sh
set -euo pipefail

SOURCE_IMAGE="${1:-argus-sandbox:latest}"
CATEGORIES=(web recon cloud network browser binary)

TAGGER="podman"
command -v podman >/dev/null 2>&1 || TAGGER="docker"

for category in "${CATEGORIES[@]}"; do
    target="docker.io/library/argus-kali-${category}:latest"
    "$TAGGER" tag "$SOURCE_IMAGE" "$target"
    echo "tagged ${SOURCE_IMAGE} -> ${target}"
done
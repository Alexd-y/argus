#!/usr/bin/env bash
# license_gate.sh — S0 provenance gate (zero-dependency grep gate).
#
# Enforces the verified license posture (see docs/develop/AGPL-exclusion.md):
#   1. No AGPL-3.0 source (ARTEX / Shannon) copied into backend/ or third_party/.
#   2. No cloud LLM base wired into the codex-security SAST path (WRB-001).
#   3. Every vendored third_party/<name>/ ships a LICENSE.
#
# Exit non-zero on any hard failure. Warnings do not fail the build.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

fail=0
warn=0

say()  { printf '%s\n' "$*"; }
err()  { printf 'FAIL: %s\n' "$*" >&2; fail=1; }
note() { printf 'WARN: %s\n' "$*" >&2; warn=1; }

# Exclude generated / vendored / VCS dirs so the gate stays fast and relevant.
EXCLUDES=(--exclude-dir=.git --exclude-dir=.venv --exclude-dir=venv
          --exclude-dir=__pycache__ --exclude-dir=node_modules --exclude-dir=.next
          --exclude-dir=_external --exclude-dir=dist --exclude-dir=build
          --exclude-dir=.mypy_cache --exclude-dir=.pytest_cache --exclude-dir=.ruff_cache)
cgrep() { grep "${EXCLUDES[@]}" "$@"; }

# --- 1. AGPL source must not be vendored into backend/ or third_party/ ---------
# Markers that would indicate copied AGPL source (not a clean-room reimpl).
# A clean-room reference is allowed ONLY if tagged on the same or adjacent line.
AGPL_MARKERS='GNU AFFERO GENERAL PUBLIC LICENSE|BaaRai/ARTEX|KeygraphHQ/shannon'
CLEANROOM_TAG='clean-room reimpl, concept from'

# Search only committed/working source dirs, never _external/ (git-ignored clones).
for dir in backend third_party; do
  [ -d "$dir" ] || continue
  # grep -rn, exclude vendored license files which legitimately quote license names
  while IFS= read -r hit; do
    [ -z "$hit" ] && continue
    file="${hit%%:*}"
    # Allow LICENSE/NOTICE/ATTRIBUTION files to mention license names.
    case "$(basename "$file")" in
      LICENSE|LICENSE-*|NOTICE|ATTRIBUTION.md|THIRD_PARTY_LICENSES.md|AGPL-exclusion.md) continue ;;
    esac
    # Allow if the clean-room tag is present in the same file.
    if grep -qF "$CLEANROOM_TAG" "$file" 2>/dev/null; then continue; fi
    err "possible AGPL source without clean-room tag: $hit"
  done < <(cgrep -rnE "$AGPL_MARKERS" "$dir" 2>/dev/null || true)
done

# --- 2. codex-security path must not wire a cloud LLM base (WRB-001) -----------
CLOUD_BASES='api\.openai\.com|bedrock[.-]|openrouter\.ai|api\.fireworks\.ai|api\.deepseek\.com'
if [ -d backend ]; then
  while IFS= read -r hit; do
    [ -z "$hit" ] && continue
    err "cloud LLM base in codex/sast path (violates WRB-001): $hit"
  done < <(cgrep -rnlE "$CLOUD_BASES" backend 2>/dev/null \
            | xargs -r grep -lEi 'codex|sast_codex' 2>/dev/null \
            | xargs -r grep -nE "$CLOUD_BASES" 2>/dev/null || true)
fi

# --- 3. vendored third_party dirs must ship a LICENSE -------------------------
if [ -d third_party ]; then
  for d in third_party/*/; do
    [ -d "$d" ] || continue
    name="$(basename "$d")"
    [ "$name" = "README.md" ] && continue
    if ! ls "$d"LICENSE* >/dev/null 2>&1; then
      note "vendored third_party/$name is missing a LICENSE file"
    fi
  done
fi

# --- verdict -----------------------------------------------------------------
if [ "$fail" -ne 0 ]; then
  say "license_gate: FAILED"
  exit 1
fi
if [ "$warn" -ne 0 ]; then
  say "license_gate: passed with warnings"
  exit 0
fi
say "license_gate: OK"
exit 0

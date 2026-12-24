#!/usr/bin/env bash
# infra/wordlists_provision.sh — plan §8.5 (E2e): materialize the wordlist
# mount consumed by sandbox tools at /wordlists (compose bind, read-only).
#
# Sources (verified 2026-12-24, all raw.githubusercontent 200):
#   - SecLists (danielmiessler/SecLists@master): subdomains / web-content /
#     passwords / usernames / default-credentials CSV.
#   - rockyou.txt.gz is NOT fetched here: it ships in the sandbox image via
#     the Kali `wordlists` apt package (/usr/share/wordlists/rockyou.txt.gz,
#     Dockerfile.sandbox base stage) — >130MB, wrong for a bind mount.
#
# Idempotent: existing non-empty files are skipped (FORCE=1 to re-download).
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="$HERE/wordlists"
BASE="https://raw.githubusercontent.com/danielmiessler/SecLists/master"

fetch() {  # fetch <remote-path> <local-rel-path> <min-lines>
  local remote="$1" rel="$2" min_lines="$3"
  local out="$DEST/$rel"
  mkdir -p "$(dirname "$out")"
  if [[ -s "$out" && "${FORCE:-0}" != "1" ]]; then
    echo "SKIP  $rel (exists)"
    return 0
  fi
  echo "GET   $rel"
  curl -fsSL --retry 3 --max-time 300 -o "$out.part" "$BASE/$remote"
  local lines
  lines=$(wc -l < "$out.part" | tr -d ' ')
  if (( lines < min_lines )); then
    echo "FAIL  $rel: $lines lines < $min_lines (truncated?)" >&2
    rm -f "$out.part"
    return 1
  fi
  mv "$out.part" "$out"
  echo "OK    $rel ($lines lines, $(du -h "$out" | cut -f1))"
}

fetch "Discovery/DNS/subdomains-top1million-110000.txt"               "subdomains/subdomains-top1million-110000.txt" 1000
fetch "Discovery/Web-Content/common.txt"                              "fuzzing/common.txt"                           1000
fetch "Discovery/Web-Content/DirBuster-2007_directory-list-2.3-small.txt" "fuzzing/dirbuster-directory-list-2.3-small.txt" 1000
fetch "Passwords/Common-Credentials/10k-most-common.txt"              "passwords/10k-most-common.txt"                1000
fetch "Passwords/Common-Credentials/Pwdb_top-1000.txt"                "passwords/pwdb-top-1000.txt"                  100
fetch "Usernames/top-usernames-shortlist.txt"                         "usernames/top-usernames-shortlist.txt"        5
fetch "Passwords/Default-Credentials/default-passwords.csv"           "combos/default-passwords.csv"                 100

# custom/ — organization-specific static lists live here (git-ignored);
# OSINT-derived dynamic lists flow through the quick_fuzz_wordlist_path
# option channel (handlers.py) instead. Seed a README so the dir exists.
mkdir -p "$DEST/custom"
if [[ ! -f "$DEST/custom/README.md" ]]; then
  cat > "$DEST/custom/README.md" <<'EOF'
# custom/ — organization wordlists
Drop static, tenant-specific lists here (they appear at /wordlists/custom/
inside the sandbox, read-only). Dynamic OSINT-derived lists are passed via
the scan option `quick_fuzz_wordlist_path`, not this directory.
EOF
  echo "OK    custom/README.md (seeded)"
fi

echo
echo "Provisioned tree:"
find "$DEST" -type f | sort
du -sh "$DEST"
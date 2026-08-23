#!/usr/bin/env bash
# Full-tree repair: rebuild a signed APKINDEX.tar.gz from every .apk in a
# local arch directory. The server does *not* do this on publish.
#
# Default publish path (incremental):
#   PUT:    melange index -o APKINDEX.tar.gz -a <arch> --signing-key $KEY \
#             --merge --source APKINDEX.tar.gz new.apk
#   DELETE: filter that name out of APKINDEX, then
#             melange sign-index --signing-key $KEY --force APKINDEX.tar.gz
#
# Use this script only to repair a local tree outside the HTTP API:
#
# Usage: reindex.sh <arch-dir> <arch> <signing-key>
set -euo pipefail

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" || $# -lt 3 ]]; then
  echo "Usage: reindex.sh <arch-dir> <arch> <signing-key>" >&2
  echo "Example: reindex.sh /data/os/x86_64 x86_64 /secrets/melange.rsa" >&2
  exit 2
fi

ARCH_DIR="$1"
ARCH="$2"
SIGNING_KEY="$3"
MELANGE_BIN="${MELANGE_BIN:-melange}"

if [[ ! -d "$ARCH_DIR" ]]; then
  echo "reindex.sh: $ARCH_DIR is not a directory" >&2
  exit 1
fi
if [[ ! -f "$SIGNING_KEY" ]]; then
  echo "reindex.sh: SIGNING_KEY $SIGNING_KEY is missing" >&2
  exit 1
fi

shopt -s nullglob
apks=("$ARCH_DIR"/*.apk)
shopt -u nullglob

dest="$ARCH_DIR/APKINDEX.tar.gz"
if [[ ${#apks[@]} -eq 0 ]]; then
  rm -f "$dest"
  echo "reindex.sh: no .apk files; removed $dest"
  exit 0
fi

tmp="$dest.tmp"
rm -f "$tmp"
(
  cd "$ARCH_DIR"
  names=()
  for f in *.apk; do
    names+=("$f")
  done
  # Same argv as MelangeIndexArgs / MelangeIndexer.
  "$MELANGE_BIN" index -o "$(basename "$tmp")" -a "$ARCH" --signing-key "$SIGNING_KEY" "${names[@]}"
)
mv -f "$tmp" "$dest"
echo "reindex.sh: wrote $dest (${#apks[@]} packages)"

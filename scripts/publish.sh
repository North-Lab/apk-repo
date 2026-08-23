#!/usr/bin/env bash
# Upload *.apk files from a local packages/<arch>/ tree to apk-repo, then
# APKINDEX.tar.gz if the caller already built one (CI merge+sign).
# This script does not generate or sign an index.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: publish.sh [packages-dir]

packages-dir may be:
  packages/           directory of arch folders (x86_64, aarch64, ...)
  packages/x86_64     a single arch folder of .apk files

Uploads *.apk first, then APKINDEX.tar.gz when present. CI must merge and
sign the index with the builds key before calling this script.

Environment:
  REPO_URL        repository base URL (default http://127.0.0.1:${PORT:-8080})
  PUBLISH_TOKEN   Bearer token (required)
  PORT            used only for the default REPO_URL
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

if [[ -z "${PUBLISH_TOKEN:-}" ]]; then
  echo "publish.sh: PUBLISH_TOKEN is required" >&2
  exit 1
fi

REPO_URL="${REPO_URL:-http://127.0.0.1:${PORT:-8080}}"
REPO_URL="${REPO_URL%/}"
SRC="${1:-packages}"

if [[ ! -d "$SRC" ]]; then
  echo "publish.sh: $SRC is not a directory" >&2
  exit 1
fi

is_arch_name() {
  local arch="$1"
  [[ "$arch" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]]
}

upload_file() {
  local arch="$1"
  local file="$2"
  local name code body
  name="$(basename "$file")"
  echo "PUT ${REPO_URL}/os/${arch}/${name}"
  body="$(mktemp)"
  code="$(curl -sS -o "$body" -w "%{http_code}" -X PUT \
    -H "Authorization: Bearer ${PUBLISH_TOKEN}" \
    -H "Content-Type: application/octet-stream" \
    --data-binary "@${file}" \
    "${REPO_URL}/os/${arch}/${name}")" || true
  if [[ "$code" == "409" ]]; then
    echo "publish.sh: 409 for ${name}" >&2
    cat "$body" >&2
    rm -f "$body"
    exit 1
  fi
  if [[ "$code" != "200" && "$code" != "201" ]]; then
    echo "publish.sh: PUT ${name} failed HTTP ${code}" >&2
    cat "$body" >&2
    rm -f "$body"
    exit 1
  fi
  cat "$body"
  rm -f "$body"
}

upload_arch_dir() {
  local arch="$1"
  local dir="$2"
  local file name
  local -a apks
  local index=""
  apks=()

  shopt -s nullglob
  for file in "$dir"/*.apk; do
    [[ -f "$file" ]] || continue
    apks+=("$file")
  done
  if [[ -f "$dir/APKINDEX.tar.gz" ]]; then
    index="$dir/APKINDEX.tar.gz"
  fi
  for file in "$dir"/*; do
    [[ -f "$file" ]] || continue
    name="$(basename "$file")"
    if [[ "$name" == "APKINDEX.tar.gz" || "$name" == *.apk ]]; then
      continue
    fi
    echo "skip $name" >&2
  done
  shopt -u nullglob

  if [[ ${#apks[@]} -eq 0 && -z "$index" ]]; then
    echo "publish.sh: no .apk files in $dir" >&2
    return 1
  fi

  for file in "${apks[@]}"; do
    upload_file "$arch" "$file"
  done
  if [[ -n "$index" ]]; then
    upload_file "$arch" "$index"
  fi
}

has_apk=0
shopt -s nullglob
for file in "$SRC"/*.apk; do
  [[ -f "$file" ]] && has_apk=1 && break
done
shopt -u nullglob

if [[ "$has_apk" -eq 1 ]]; then
  arch="$(basename "$SRC")"
  if ! is_arch_name "$arch"; then
    echo "publish.sh: $arch is not a valid architecture name" >&2
    exit 1
  fi
  upload_arch_dir "$arch" "$SRC"
else
  found=0
  for dir in "$SRC"/*; do
    [[ -d "$dir" ]] || continue
    arch="$(basename "$dir")"
    is_arch_name "$arch" || continue
    upload_arch_dir "$arch" "$dir"
    found=1
  done
  if [[ "$found" -eq 0 ]]; then
    echo "publish.sh: no architecture directories under $SRC" >&2
    exit 1
  fi
fi

echo "published to ${REPO_URL}"

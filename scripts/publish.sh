#!/usr/bin/env bash
# Upload a local packages/<arch>/ tree (or a single arch directory) to apk-repo.
# CI in North-Lab/builds should call this after `melange index` — this script
# does not sign or rebuild APKINDEX.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: publish.sh [packages-dir]

packages-dir may be:
  packages/           directory of arch folders (x86_64, aarch64, ...)
  packages/x86_64     a single arch folder of .apk + APKINDEX.tar.gz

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

is_allowed() {
  local name="$1"
  [[ "$name" == "APKINDEX.tar.gz" ]] && return 0
  [[ "$name" == *.apk ]] && return 0
  [[ "$name" == .SIGN.* ]] && return 0
  return 1
}

is_arch_name() {
  local arch="$1"
  [[ "$arch" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$ ]]
}

upload_file() {
  local arch="$1"
  local file="$2"
  local name
  name="$(basename "$file")"
  echo "PUT ${REPO_URL}/os/${arch}/${name}"
  curl -fsS -X PUT \
    -H "Authorization: Bearer ${PUBLISH_TOKEN}" \
    -H "Content-Type: application/octet-stream" \
    --data-binary "@${file}" \
    "${REPO_URL}/os/${arch}/${name}"
}

upload_arch_dir() {
  local arch="$1"
  local dir="$2"
  local file name
  local -a apks signs indexes
  apks=()
  signs=()
  indexes=()

  shopt -s nullglob
  for file in "$dir"/* "$dir"/.[!.]*; do
    [[ -f "$file" ]] || continue
    name="$(basename "$file")"
    if ! is_allowed "$name"; then
      echo "skip $name" >&2
      continue
    fi
    case "$name" in
      APKINDEX.tar.gz) indexes+=("$file") ;;
      .SIGN.*) signs+=("$file") ;;
      *) apks+=("$file") ;;
    esac
  done
  shopt -u nullglob

  if [[ ${#apks[@]} -eq 0 && ${#indexes[@]} -eq 0 && ${#signs[@]} -eq 0 ]]; then
    echo "publish.sh: no package files in $dir" >&2
    return 1
  fi

  for file in "${apks[@]}"; do
    upload_file "$arch" "$file"
  done
  for file in "${signs[@]}"; do
    upload_file "$arch" "$file"
  done
  # Index last so clients do not see a new APKINDEX without its apks.
  for file in "${indexes[@]}"; do
    upload_file "$arch" "$file"
  done
}

# Single arch dir (contains .apk / APKINDEX) vs a packages/ tree of arch dirs.
has_package_file=0
shopt -s nullglob
for file in "$SRC"/*.apk "$SRC"/APKINDEX.tar.gz "$SRC"/.SIGN.*; do
  [[ -f "$file" ]] && has_package_file=1 && break
done
shopt -u nullglob

if [[ "$has_package_file" -eq 1 ]]; then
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

#!/usr/bin/env bash
# Download the bge-small-en-v1.5 embedding model (ONNX export, about 134 MB) into a model
# directory and verify every file against scripts/model.sha256. Argus itself never downloads
# anything: hybrid search and embedding read these local files, and report a named
# "model unavailable" error when they are absent.
#
# usage: scripts/fetch-model.sh [MODEL_DIR]
#   MODEL_DIR defaults to $ARGUS_MODEL_DIR, else /var/cache/argus/models/bge-small-en-v1.5.
# Files already present with the right checksum are kept; a bad download is never installed.
set -euo pipefail

repo=Xenova/bge-small-en-v1.5
revision=ea104dacec62c0de699686887e3f920caeb4f3e3
base="https://huggingface.co/$repo/resolve/$revision"
sums="$(cd "$(dirname "$0")" && pwd)/model.sha256"
dir=${1:-${ARGUS_MODEL_DIR:-/var/cache/argus/models/bge-small-en-v1.5}}

command -v curl >/dev/null || { echo "fetch-model.sh: curl is required" >&2; exit 69; }
umask 022
mkdir -p "$dir/onnx"
work=$(mktemp -d "$dir/.fetch.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

while read -r sum file; do
  [[ -n $sum && $sum != \#* ]] || continue
  if [[ -f $dir/$file ]] && echo "$sum  $dir/$file" | sha256sum --check --status; then
    echo "ok       $file"
    continue
  fi
  mkdir -p "$work/$(dirname "$file")"
  curl --fail --location --silent --show-error --retry 3 -o "$work/$file" "$base/$file"
  if ! echo "$sum  $work/$file" | sha256sum --check --status; then
    echo "fetch-model.sh: checksum mismatch for $file; nothing installed" >&2
    exit 65
  fi
  mv -f "$work/$file" "$dir/$file"
  echo "fetched  $file"
done <"$sums"
echo "model ready in $dir"

#!/usr/bin/env bash
# Install the Argus binaries, a starting configuration and the systemd units.
#
# The layout is FHS: binaries in /usr/local/bin, configuration in /etc/argus, state, cache and
# logs in /var/lib/argus, /var/cache/argus and /var/log/argus (each 0700), units in
# /etc/systemd/system. With --prefix ROOT the same layout is created below ROOT and every path in
# the units and the configuration is rewritten to match, which is how a staged or test install
# runs without touching the host. Nothing is enabled or started; the commands are printed.
set -euo pipefail

usage() {
  cat <<'USAGE'
usage: scripts/install.sh [--prefix ROOT] [--bin-from DIR]
  --prefix ROOT   install below ROOT instead of / (paths in units and config follow)
  --bin-from DIR  directory holding argus, argus-mcp and argus-http (default target/release)
USAGE
}

src=$(cd "$(dirname "$0")/.." && pwd)
prefix=""
bin_from="$src/target/release"
while (($#)); do
  case $1 in
    --prefix) prefix=${2:?--prefix needs a directory}; shift 2 ;;
    --bin-from) bin_from=${2:?--bin-from needs a directory}; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
  esac
done
if [[ -n $prefix && $prefix != /* ]]; then
  echo "install.sh: --prefix must be an absolute path" >&2
  exit 2
fi
prefix=${prefix%/}

bindir=$prefix/usr/local/bin
etc=$prefix/etc/argus
units=$prefix/etc/systemd/system
state=$prefix/var/lib/argus
cache=$prefix/var/cache/argus
logs=$prefix/var/log/argus

for b in argus argus-mcp argus-http; do
  if [[ ! -x $bin_from/$b ]]; then
    echo "install.sh: $bin_from/$b is missing; run 'cargo build --release --locked' first" >&2
    exit 69
  fi
done

umask 022
install -d -m 0755 "$bindir" "$etc" "$units"
install -m 0755 "$bin_from/argus" "$bin_from/argus-mcp" "$bin_from/argus-http" "$bindir/"
install -d -m 0700 "$state" "$cache" "$cache/models" "$logs"

render() {
  sed -e "s#/usr/local/bin/#$bindir/#g" \
      -e "s#/etc/argus/#$etc/#g" \
      -e "s#/var/lib/argus#$state#g" \
      -e "s#/var/cache/argus#$cache#g" \
      -e "s#/var/log/argus#$logs#g" "$1"
}

for unit in "$src"/integration/systemd/*.service "$src"/integration/systemd/*.timer; do
  render "$unit" >"$units/$(basename "$unit")"
  chmod 0644 "$units/$(basename "$unit")"
done
if [[ ! -e $etc/argus.json ]]; then
  render "$src/config/argus.example.json" >"$etc/argus.json"
  chmod 0600 "$etc/argus.json"
fi

cat <<NEXT
Installed binaries in $bindir and units in $units.
Configuration: $etc/argus.json (set corpus.roots before the first sync).
Next steps:
  $src/scripts/fetch-model.sh $cache/models/bge-small-en-v1.5   # optional: hybrid search
  ARGUS_CONFIG=$etc/argus.json $bindir/argus migrate --init
  ARGUS_CONFIG=$etc/argus.json $bindir/argus ann-init
  systemctl daemon-reload && systemctl enable --now argus-sync.timer argus-deep.timer argus-http.service
NEXT

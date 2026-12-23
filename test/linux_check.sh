#!/usr/bin/env bash
# Linux install, service and recovery check for Argus. Run as root on a systemd host:
#
#   test/linux_check.sh WORK_DIR [UNIT_PREFIX]
#
# 1. installs into WORK_DIR/prefix with scripts/install.sh --prefix (nothing in the host's paths);
# 2. runs systemd-analyze verify on the shipped units and on the rendered ones;
# 3. runs the rendered sync unit's exact [Service] settings as a transient unit, reads its
#    journal, then the deep run from a transient timer, then the HTTP unit with its probes;
# 4. kills the spool drainer with SIGKILL while the store is locked and checks that the next
#    capture replays the spool, then a 2,000-event spool killed mid-drain and resumed by sync;
# 5. backup create, verify and restore-check, and a full integrity check.
#
# Transient units are named UNIT_PREFIX-* (default argus-check) and are stopped at the end.
# The binaries come from ARGUS_BIN_FROM (default target/release). Exit 0 only if every check
# passes; each check prints one PASS or FAIL line.
set -uo pipefail

W=${1:?usage: test/linux_check.sh WORK_DIR [UNIT_PREFIX]}
P=${2:-argus-check}
src=$(cd "$(dirname "$0")/.." && pwd)
bin_from=${ARGUS_BIN_FROM:-$src/target/release}
failures=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; failures=$((failures + 1)); }
check() { local what=$1; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

[[ $(id -u) == 0 ]] || { echo "linux_check.sh: run as root (systemd-run, unshare)" >&2; exit 2; }
[[ ! -e $W ]] || { echo "linux_check.sh: $W already exists; use a fresh directory" >&2; exit 2; }
mkdir -p "$W"
W=$(cd "$W" && pwd)
R=$W/prefix
A=$R/usr/local/bin/argus
CFG=$R/etc/argus/argus.json
STATE=$R/var/lib/argus
UNITS=$R/etc/systemd/system
export ARGUS_CONFIG=$CFG
unset ARGUS_DB ARGUS_STATE_DIR ARGUS_SPOOL ARGUS_PAUSE ARGUS_CAPTURE_LOG ARGUS_ANN_DIR

cleanup() {
  systemctl stop "$P-http.service" "$P-deep.timer" "$P-deep.service" 2>/dev/null
  systemctl reset-failed "$P-sync.service" "$P-deep.service" "$P-http.service" 2>/dev/null
  [[ -n ${holder:-} ]] && kill "$holder" 2>/dev/null
  return 0
}
trap cleanup EXIT

echo "== install"
"$src/scripts/install.sh" --prefix "$R" --bin-from "$bin_from" >"$W/install.log" 2>&1
check "install.sh --prefix exit 0" test $? -eq 0
check "binaries installed" test -x "$A" -a -x "$R/usr/local/bin/argus-mcp" -a -x "$R/usr/local/bin/argus-http"
check "state, cache and log directories are 0700" \
  test "$(stat -c %a "$STATE") $(stat -c %a "$R/var/cache/argus") $(stat -c %a "$R/var/log/argus")" = "700 700 700"
check "rendered units point into the prefix" grep -q "ExecStart=$A sync" "$UNITS/argus-sync.service"
check "no host path left in rendered units" bash -c "! grep -hE '=(/usr/local/bin|/var/lib/argus|/var/cache/argus|/var/log/argus|/etc/argus)' '$UNITS'/*.service"
python3 - "$CFG" "$src/demo/corpus" <<'PY'
import json, sys
p, corpus = sys.argv[1], sys.argv[2]
c = json.load(open(p))
c["corpus"]["roots"] = [corpus]
json.dump(c, open(p, "w"), indent=2)
PY
"$A" migrate --init >/dev/null && "$A" ann-init >/dev/null
check "store created 0600" test "$(stat -c %a "$STATE/argus.sqlite3")" = 600

echo "== systemd-analyze verify"
# Each set is verified inside its own root holding systemd's own units, so the host's other
# units neither help nor disturb the result: the shipped units with the binaries at their FHS
# paths, and the rendered units with the binaries at their prefix paths.
verify_in() {
  local vroot=$1 log=$2
  shift 2
  mkdir -p "$vroot/usr/lib/systemd" "$vroot/etc/systemd/system"
  cp -a /usr/lib/systemd/system "$vroot/usr/lib/systemd/"
  for f in "$@"; do mkdir -p "$vroot$(dirname "$f")"; cp "$f" "$vroot$f"; done
  systemd-analyze verify --root="$vroot" "$vroot"/etc/systemd/system/argus-* >"$log" 2>&1
}
vs=$W/verify-shipped
mkdir -p "$vs/usr/local/bin" "$vs/etc/systemd/system"
cp "$A" "$R/usr/local/bin/argus-http" "$vs/usr/local/bin/"
cp "$src"/integration/systemd/*.service "$src"/integration/systemd/*.timer "$vs/etc/systemd/system/"
verify_in "$vs" "$W/verify-shipped.log"
rc=$?
check "systemd-analyze verify shipped units exit $rc, $(wc -l <"$W/verify-shipped.log") output lines" test $rc -eq 0 -a ! -s "$W/verify-shipped.log"
vr=$W/verify-rendered
mkdir -p "$vr/etc/systemd/system"
cp "$UNITS"/argus-* "$vr/etc/systemd/system/"
verify_in "$vr" "$W/verify-rendered.log" "$A" "$R/usr/local/bin/argus-http"
rc=$?
check "systemd-analyze verify rendered units exit $rc, $(wc -l <"$W/verify-rendered.log") output lines" test $rc -eq 0 -a ! -s "$W/verify-rendered.log"

# The [Service] settings of a rendered unit as systemd-run properties. PrivateTmp gives the unit
# its own /tmp, which would hide a work directory or a source tree under /tmp, so both are bound
# back in (the source read-only); every other setting is the shipped unit's own.
props() {
  local unit=$1 line
  local -a out=()
  local in_service=0
  while IFS= read -r line; do
    [[ $line == "[Service]" ]] && { in_service=1; continue; }
    [[ $line == \[* ]] && { in_service=0; continue; }
    ((in_service)) || continue
    [[ -z $line || $line == \#* || $line == Type=* || $line == ExecStart=* ]] && continue
    out+=(-p "$line")
  done <"$unit"
  out+=(-p "BindPaths=$W" -p "BindReadOnlyPaths=$src")
  printf '%s\0' "${out[@]}"
}
mapfile -d '' sync_props < <(props "$UNITS/argus-sync.service")
mapfile -d '' deep_props < <(props "$UNITS/argus-deep.service")
mapfile -d '' http_props < <(props "$UNITS/argus-http.service")

echo "== sync through systemd"
since=$(date '+%Y-%m-%d %H:%M:%S')
systemd-run --quiet --unit="$P-sync" --wait --collect --service-type=oneshot \
  "${sync_props[@]}" "$A" sync >"$W/sync-run.log" 2>&1
rc=$?
check "transient $P-sync exit 0 (systemd-run --wait rc=$rc)" test $rc -eq 0
journalctl --no-pager -o cat -u "$P-sync.service" --since "$since" >"$W/sync-journal.log"
check "journalctl -u $P-sync shows the run's report" grep -q '"mode": "sync"' "$W/sync-journal.log"
check "the sync indexed the 12 demo files" grep -q '"indexed": 12' "$W/sync-journal.log"
check "the sync wrote its success record" test -s "$STATE/sync-success.json"
check "the sandboxed sync built the ANN sidecar" grep -q '"ann": "built"' "$W/sync-journal.log"

echo "== deep run through a transient timer"
systemd-run --quiet --unit="$P-deep" --on-active=1s --timer-property=AccuracySec=100ms \
  "${deep_props[@]}" "$A" sync --deep >"$W/deep-run.log" 2>&1
state=unknown
for _ in $(seq 1 240); do
  state="$(systemctl show "$P-deep.service" -p ActiveState --value 2>/dev/null)/$(systemctl show "$P-deep.service" -p Result --value 2>/dev/null)"
  if [[ -s $STATE/integrity-status.json && ( $state == inactive/success || $state == failed/* ) ]]; then
    break
  fi
  sleep 0.5
done
check "deep service finished: $state" test "$state" = inactive/success
journalctl --no-pager -o cat -u "$P-deep.service" --since "$since" >"$W/deep-journal.log"
check "journalctl -u $P-deep shows integrity ok" grep -q '"integrity": "ok"' "$W/deep-journal.log"
check "integrity-status.json records ok" grep -q '"result":"ok"' "$STATE/integrity-status.json"
systemctl stop "$P-deep.timer" 2>/dev/null

echo "== HTTP service"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
systemd-run --quiet --unit="$P-http" "${http_props[@]}" -p "Environment=ARGUS_HTTP_ADDR=127.0.0.1:$port" \
  "$R/usr/local/bin/argus-http" >"$W/http-run.log" 2>&1
code=000
for _ in $(seq 1 100); do
  code=$(curl -s -o "$W/http-health.json" -w '%{http_code}' "http://127.0.0.1:$port/api/v1/health")
  [[ $code == 200 ]] && break
  sleep 0.1
done
check "GET /api/v1/health 200" test "$code" = 200
check "POST refused 405" test "$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$port/api/v1/events")" = 405
check "foreign Host refused 421" test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: rebind.example' "http://127.0.0.1:$port/api/v1/health")" = 421
check "health from the unit reads the sync record" python3 -c "import json,sys; d=json.load(open('$W/http-health.json')); sys.exit(0 if isinstance(d['components']['projection']['last_successful_sync_at'], int) else 1)"
journalctl --no-pager -o cat -u "$P-http.service" --since "$since" >"$W/http-journal.log"
check "journalctl -u $P-http shows the listener" grep -q "listening on http://127.0.0.1:$port" "$W/http-journal.log"
systemctl stop "$P-http.service"
check "HTTP unit stopped" test "$(systemctl show "$P-http.service" -p ActiveState --value)" != active

echo "== SIGKILL of the spool drainer, replay by the next capture"
# Ledger rows of one shell session; -1 if any event_uid repeats (a replay stored something twice).
rows() {
  python3 - "$STATE/argus.sqlite3" "$1" <<'PY'
import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
n, distinct = c.execute(
    "SELECT count(*), count(DISTINCT event_uid) FROM events "
    "WHERE source='hook:zsh' AND json_extract(payload,'$.session_id')=?", (sys.argv[2],)).fetchone()
print(n if n == distinct else -1)
PY
}
spooled() { find "$STATE/spool" -maxdepth 1 -name '*.json' 2>/dev/null | wc -l; }
cap() { "$A" capture zsh --event command --cmd "echo $2" --cwd "$W" --exit 0 --seq "$2" --session "$1"; }
python3 - "$STATE/argus.sqlite3" "$W/holder.ready" <<'PY' &
import sqlite3, sys, time
c = sqlite3.connect(sys.argv[1], isolation_level=None, timeout=10)
c.execute("BEGIN EXCLUSIVE")
open(sys.argv[2], "w").close()
time.sleep(60)
PY
holder=$!
for _ in $(seq 1 100); do [[ -e $W/holder.ready ]] && break; sleep 0.05; done
sent=12
for i in $(seq 1 $sent); do cap kill9 "$i" & done
wait $(jobs -p | grep -v "^$holder$") 2>/dev/null
check "store locked: all $sent captures spooled ($(spooled) files)" test "$(spooled)" -eq $sent
"$A" --json spool --drain >/dev/null 2>&1 &
drainer=$!
sleep 0.5
kill -9 "$drainer"
wait "$drainer"
st=$?
check "drainer killed by SIGKILL while waiting on the lock (wait status $st)" test $st -eq 137
check "nothing lost to the kill ($(spooled) files still spooled, $(rows kill9) rows)" test "$(spooled)" -eq $sent
kill "$holder"
wait "$holder" 2>/dev/null
holder=
sent=$((sent + 1))
cap kill9 "$sent"
check "next capture replayed the spool: ledger rows $(rows kill9) == payloads sent $sent" test "$(rows kill9)" -eq $sent
check "spool empty after replay" test "$(spooled)" -eq 0

echo "== 2,000-event spool killed mid-drain, resumed by sync"
bulk=2000
for i in $(seq 1 $bulk); do
  "$A" --db "$W/absent.sqlite3" capture zsh --event command --cmd "echo $i" --cwd "$W" --exit 0 --seq "$i" --session bulk
done
check "absent store: $bulk captures spooled ($(spooled) files)" test "$(spooled)" -eq $bulk
"$A" --json spool --drain >/dev/null 2>&1 &
drainer=$!
sleep "${ARGUS_KILL_AFTER:-0.05}"
kill -9 "$drainer"
wait "$drainer"
st=$?
mid=$(rows bulk)
echo "     drainer wait status $st; delivered before the kill: $mid; still spooled: $(spooled)"
check "bulk drainer killed mid-drain (status $st, $mid of $bulk delivered)" test $st -eq 137 -a "$mid" -lt $bulk
"$A" --json sync >"$W/resume-sync.json" 2>&1
check "sync after the kill exit 0" test $? -eq 0
check "ledger rows $(rows bulk) == payloads sent $bulk" test "$(rows bulk)" -eq $bulk
check "spool empty after resume" test "$(spooled)" -eq 0
check "quick_check ok after the kill" test "$("$A" check | python3 -c 'import json,sys; print(json.load(sys.stdin)["result"][0])')" = ok

echo "== backup and recovery"
"$A" backup create --dir "$W/bk" >"$W/backup.json"
check "backup create exit 0" test $? -eq 0
b=$(python3 -c "import json; print(json.load(open('$W/backup.json'))['backup'])")
"$A" backup verify "$b" >"$W/backup-verify.json"
check "backup verify exit 0" test $? -eq 0
"$A" backup restore-check "$b" >"$W/restore-check.json"
check "backup restore-check exit 0" test $? -eq 0
"$A" check --full >"$W/check-full.json"
check "check --full exit 0" test $? -eq 0

echo "== result: $failures failure(s)"
exit $((failures > 0))

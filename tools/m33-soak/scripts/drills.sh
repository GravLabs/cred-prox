#!/usr/bin/env bash
# M56 slice 4 UNIT 2 drill driver: seven failure drills on one fresh stack, each with a
# pre-stated expectation (from faults.sh), a caller window under load, a recovery window,
# and a secret scan whose zero is trusted ONLY after a same-run canary proves the scanner
# live (lead mandate: every zero gets its own positive control). Driver skeleton and
# watchdog doctrine from phase-b3.sh; nothing here rebuilds the image - stamp-guard gates.
# Usage: CANARY_PY=<scancanary-plant.py> [WINDOW_MINUTES=3 VUS=20] drills.sh
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
WINDOW_MINUTES="${WINDOW_MINUTES:-3}"
VUS="${VUS:-20}"
LOAD_LIMIT="${SOAK_LOAD_LIMIT:-40}"
CANARY_PY="${CANARY_PY:?set CANARY_PY to the plant/verify script path}"

RUN="/tmp/m33-drills-$(date -u +%Y%m%d-%H%M%S)"
mkdir -p "$RUN/journal" "$RUN/faults" "$RUN/logs" "$RUN/canaries"
touch "$RUN/stats.csv" "$RUN/k6-line.csv"
chmod 777 "$RUN"; chmod 666 "$RUN/k6-line.csv" "$RUN/stats.csv" "$RUN/k6-summary.json" 2>/dev/null

WATCH=""
cleanup() {
  [ -n "$WATCH" ] && kill "$WATCH" 2>/dev/null
  docker compose logs --no-color soakhost > "$RUN/logs/soakhost.log" 2>/dev/null
  bash "$HERE/scripts/teardown.sh"
}
trap cleanup EXIT

(cd "$HERE/../.." && bash tools/m33-soak/scripts/stamp-guard.sh) || { echo "STAMP-PRECHECK-FAIL"; exit 1; }
"$HERE/scripts/init-secrets.sh" "$RUN" || { echo "INIT-FAIL"; exit 1; }
export SOAK_RUN_DIR="$RUN" SOAK_VUS="$VUS"
cd "$HERE/compose" || exit 2
docker compose up -d toxiproxy wiremock soakhost || { echo "UP-FAIL"; exit 1; }
for _ in $(seq 1 90); do
  curl -fsS http://127.0.0.1:18080/healthz >/dev/null 2>&1 && break
  sleep 2
done
curl -fsS http://127.0.0.1:18080/healthz >/dev/null || { echo "HEALTH-FAIL"; exit 1; }
# startup strip of scenario-gated mappings (phase-b3 lesson): the fault stems load but
# must never shadow a flipstub priority-0 swap; forced scenario state is not resettable.
python3 -I - <<'PY' || { echo "SCENARIO-STRIP-FAIL"; exit 1; }
import json, urllib.request
W = 'http://127.0.0.1:18081'
def req(m, p):
    r = urllib.request.Request(W + p, method=m)
    with urllib.request.urlopen(r) as x:
        return x.read().decode()
ms = json.loads(req('GET', '/__admin/mappings'))['mappings']
ids = [m['id'] for m in ms if m.get('scenarioName')]
for i in ids:
    req('DELETE', '/__admin/mappings/' + i)
print('SCENARIO-MAPPINGS-REMOVED', len(ids))
PY
echo "DRILLS-START dir=$RUN window=${WINDOW_MINUTES}m vus=$VUS drills=d1..d6+d7"

TOTAL=$(( 14 * WINDOW_MINUTES + 15 ))
(
  end=$(( $(date +%s) + TOTAL * 60 ))
  tick=0
  s=""
  trap '[ -n "$s" ] && kill "$s" 2>/dev/null; exit 0' TERM INT HUP
  while [ "$(date +%s)" -lt "$end" ]; do
    sleep 60 & s=$!; wait "$s"; s=""
    tick=$((tick + 1))
    for c in m33-soak-soakhost-1 m33-soak-wiremock-1 m33-soak-toxiproxy-1; do
      st="$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo gone)"
      if [ "$st" != running ]; then
        echo "WATCHDOG-CONTAINER-DEAD $c=$st at $(date -u +%H:%M:%SZ)"
        touch "$RUN/ABORT"
        ids="$(docker ps -q --filter "label=m33-soak-run=$RUN" 2>/dev/null || true)"
        [ -n "$ids" ] && docker stop $ids 2>/dev/null || true
        exit 0
      fi
    done
    if [ $((tick % 30)) -eq 0 ]; then
      load5="$(awk '{print int($1)}' /proc/loadavg)"
      echo "watchdog: 5-min load $load5"
      if [ "$load5" -gt "$LOAD_LIMIT" ]; then
        echo "BACKOFF: load $load5 > $LOAD_LIMIT"
        touch "$RUN/ABORT"
        ids="$(docker ps -q --filter "label=m33-soak-run=$RUN" 2>/dev/null || true)"
        [ -n "$ids" ] && docker stop $ids 2>/dev/null || true
        exit 0
      fi
    fi
  done
) &
WATCH=$!
aborted() { [ -f "$RUN/ABORT" ]; }
jreset() { curl -fsS -X DELETE http://127.0.0.1:18081/__admin/requests >/dev/null 2>&1 \
             || echo "WARN journal-reset-failed"; }
jsave() { curl -fsS http://127.0.0.1:18081/__admin/requests | gzip > "$RUN/journal/journal-$1.json.gz"; }
k6_window() {
  SOAK_MINUTES="$WINDOW_MINUTES" docker compose --profile load run --rm --label "m33-soak-run=$RUN" k6 \
    && cp "$RUN/k6-summary.json" "$RUN/faults/k6-summary-$1.json" 2>/dev/null
}
canary_check() { # plant this run's sentinels once; the UNCHANGED scan must catch them all
  local label="$1" d="$RUN/canaries/$1" rc=0
  rm -rf "$d"; mkdir -p "$d"
  python3 -I "$CANARY_PY" plant "$RUN/sentinels.txt" "$d" >> "$RUN/faults/fault-log.txt" || return 1
  bash "$HERE/scripts/secret-scan.sh" "$d" >/dev/null 2>&1 || rc=$?
  [ "$rc" -eq 1 ] || { echo "CANARY-$label-NOTCAUGHT rc=$rc"; return 1; }
  python3 -I "$CANARY_PY" verify "$RUN/sentinels.txt" "$d" | tee -a "$RUN/faults/fault-log.txt" \
    | grep -q 'missing_patterns=\[\]' || { echo "CANARY-$label-INCOMPLETE"; return 1; }
  echo "CANARY-$label-CAUGHT"
}
run_drill() { # run_drill <label> <lever>
  local label="$1" lever="$2" out rc
  aborted && return 1
  canary_check "$label" || { echo "FAULT-$label-FAIL canary"; return 1; }
  echo "FAULT-$label-SET"
  out="$(bash "$HERE/scripts/faults.sh" "$lever" set 2>&1)"; rc=$?
  printf '%s\n' "$out" >> "$RUN/faults/fault-log.txt"
  [ $rc -eq 0 ] || { echo "FAULT-$label-FAIL set (rc=$rc)"; return 1; }
  jreset
  k6_window "$label-window" || { aborted && echo "FAULT-$label-FAIL window (watchdog)"; echo "FAULT-$label-FAIL window"; return 1; }
  jsave "$label-window"
  echo "FAULT-$label-WINDOW-DONE"
  out="$(bash "$HERE/scripts/faults.sh" "$lever" clear 2>&1)"; rc=$?
  printf '%s\n' "$out" >> "$RUN/faults/fault-log.txt"
  [ $rc -eq 0 ] || { echo "FAULT-$label-FAIL clear (rc=$rc)"; return 1; }
  echo "FAULT-$label-CLEARED"
  jreset
  k6_window "$label-recovery" || { aborted && echo "FAULT-$label-FAIL recovery (watchdog)"; echo "FAULT-$label-FAIL recovery"; return 1; }
  jsave "$label-recovery"
  echo "FAULT-$label-RECOVERED"
  aborted && { echo "FAULT-$label-FAIL (watchdog)"; return 1; }
  docker compose logs --no-color --since "$((WINDOW_MINUTES * 2 + 1))m" soakhost > "$RUN/faults/host-$label.log" 2>/dev/null
  bash "$HERE/scripts/secret-scan.sh" "$RUN" || { echo "FAULT-$label-FAIL secret-scan"; return 1; }
  echo "FAULT-$label-SCAN-ZERO"
  echo "FAULT-$label-DONE"
}
run_restart() { # d7: process restart under load (PRE-STATED below)
  aborted && return 1
  canary_check d7 || { echo "FAULT-d7-FAIL canary"; return 1; }
  echo "EXPECTATION: restart under load: callers get connection refusals during the stop (seconds), checks return to 100% in the recovery window, healthz back <=60s; stats.csv counters RESET at restart (collector is in-process) - expected, not a defect" | tee -a "$RUN/faults/fault-log.txt"
  ( sleep 45; docker compose restart soakhost && echo "RESTART-ISSUED $(date -u +%H:%M:%SZ)" ) >> "$RUN/faults/fault-log.txt" 2>&1 &
  local RS=$!
  k6_window d7-window || { aborted && echo "FAULT-d7-FAIL window (watchdog)"; echo "FAULT-d7-FAIL window"; return 1; }
  wait "$RS"
  echo "FAULT-d7-WINDOW-DONE"
  for _ in $(seq 1 30); do
    curl -fsS http://127.0.0.1:18080/healthz >/dev/null 2>&1 && break
    sleep 2
  done
  curl -fsS http://127.0.0.1:18080/healthz >/dev/null || { echo "FAULT-d7-FAIL healthz after restart"; return 1; }
  jreset
  k6_window d7-recovery || { aborted && echo "FAULT-d7-FAIL recovery (watchdog)"; echo "FAULT-d7-FAIL recovery"; return 1; }
  jsave d7-recovery
  echo "FAULT-d7-RECOVERED"
  docker compose logs --no-color --since "$((WINDOW_MINUTES + 2))m" soakhost > "$RUN/faults/host-d7.log" 2>/dev/null
  bash "$HERE/scripts/secret-scan.sh" "$RUN" || { echo "FAULT-d7-FAIL secret-scan"; return 1; }
  echo "FAULT-d7-SCAN-ZERO"
  echo "FAULT-d7-DONE"
}

# DRILLS overrides the drill list (pairs: label lever ...); D7=0 skips the restart leg.
# Defaults are the full suite; both env vars exist for single-drill re-runs (e.g. d6 re-drill).
if [ -n "${DRILLS:-}" ]; then set -- $DRILLS; else set -- d1 vendor-slow d2 vendor-down d3 vendor-5xx d4a idp-5xx d4b idp-malformed d4c idp-timeout d5 kv-outage d6 badconfig; fi
while [ $# -gt 0 ]; do
  run_drill "$1" "$2" || { echo "DRILLS-ABORT at $1"; kill "$WATCH" 2>/dev/null; exit 1; }
  shift 2
done
if [ "${D7:-1}" != "0" ]; then run_restart || { echo "DRILLS-ABORT at d7"; kill "$WATCH" 2>/dev/null; exit 1; }; fi
docker compose logs --no-color soakhost > "$RUN/logs/soakhost.log" 2>/dev/null
aborted && { echo "DRILLS-ABORT (watchdog before final scan)"; kill "$WATCH" 2>/dev/null; exit 1; }
bash "$HERE/scripts/secret-scan.sh" "$RUN" || { echo "FINAL-SCAN-FAILED"; kill "$WATCH" 2>/dev/null; exit 1; }
echo "FINAL-SCAN-ZERO"
kill "$WATCH" 2>/dev/null
echo "DRILLS-DONE dir=$RUN"

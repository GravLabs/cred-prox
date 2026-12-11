#!/usr/bin/env bash
# Hold-release drill with a release gate. The recorded u26/u27 release legs (and the
# 0-in-30 headline they produced) wrote the release on a fixed timer, while the
# route-table hold announcement is measured to land 23-53 s after the gut write, or
# never in some episodes: a release could therefore run while nothing was held, and
# the held denominator was never recorded. This drill makes that impossible. Each
# episode guts the configuration, waits (2 s polls, max 40 s extra) for the library's
# hold Error line, and only then writes the release; the sum line prints gated/N.
# An episode whose hold never appears is counted in timeouts=, not hidden.
# GATE SIGNAL: the completeness Error line that engages the hold (fires with the
# fault, measured present in every hold episode). The route-table hold announcement
# needs a rebuild after the fault and lands late or never — it is not the gate.
# SCOPE: this is the gating instrument only. k6 runs for pressure and its summary
# numbers are echoed at the deliberate stop for context; per-episode traffic
# analysis is not part of this script. Its stdout is followed into the run dir
# from launch: a --rm container is gone before anything could ask for its logs.
# BAR (declared here, before launch): HOLDRELEASE-GATE-STAT timeouts=0 AND gated=N.
# EXIT STATUS: 0 the declared bar passed; 1 NOT-PASSED, a real completed
# negative result (callers already gate on it); 2 an abort - the instrument
# broke and the run measured nothing (fail(), or the compose cd further down).
# The EXIT trap cleans up on every path, abort included.
# Usage: [N=10] [WINDOW_SECONDS=120] tools/m33-soak/scripts/hold-release-drill.sh
# No image build: stamp-guard gates the bytes, as every heavy leg in this folder.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
MAP="$HERE/wiremock/mappings"
WM=http://127.0.0.1:18081
N="${N:-10}"
WIN="${WINDOW_SECONDS:-120}"
RUN="/tmp/m33-holdrelease-$(date -u +%Y%m%d-%H%M%S)"
LEG="$RUN/holdrelease.log"
K6LOGPID=""
mkdir -p "$RUN/faults" "$RUN/episodes"
chmod 777 "$RUN"

leg() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*" | tee -a "$LEG"; }
iso() { date -u -d "@$1" +'%Y-%m-%dT%H:%M:%SZ'; }
fail() { leg "HOLDRELEASE-ABORT $*"; exit 2; }

cleanup() {
  # A one-off compose run container survives compose down, and an aborted leg's
  # load generator would then run to its own expiry inside someone else's
  # measurement window: stop and remove every container labelled for this run
  # on EVERY exit path, abort included.
  for c in $(docker ps -aq --filter "label=m33-soak-run=$RUN" 2>/dev/null); do
    docker kill "$c" >/dev/null 2>&1 || true
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  kill "${K6LOGPID:-}" 2>/dev/null || true
  (cd "$HERE/compose" && docker compose logs --no-color soakhost > "$RUN/soakhost.log" 2>/dev/null)
  bash "$HERE/scripts/teardown.sh" || true
}
trap cleanup EXIT

flipstub() { # flipstub <mapping-file-stem> — priority-0 copy swap (faults.sh doctrine)
  local stem="$1" body id
  body="$(python3 -I -c "
import json,sys
d=json.load(open(sys.argv[1]))
for k in ('scenarioName','requiredScenarioState','newScenarioState'): d.pop(k,None)
d['priority']=0
d['name']='swap-'+sys.argv[2]
print(json.dumps(d))" "$MAP/$stem.json" "$stem")" || return 1
  id="$(curl -fsS -X POST "$WM/__admin/mappings" -H 'Content-Type: application/json' -d "$body" \
        | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["id"])')" || return 1
  echo "$id" > "$RUN/faults/.stub-$stem.id"
  echo "swap-on $stem id=${id:0:8}"
}
dropstub() { # dropstub <mapping-file-stem>
  # Two local statements: one local command expands every right-hand side before
  # assigning, so referencing stem in the same line trips the unset-variable guard.
  local stem="$1"
  local idf="$RUN/faults/.stub-$stem.id"
  [ -s "$idf" ] || { echo "swap-off $stem FAILED: no persisted stub id"; return 1; }
  curl -fsS -X DELETE "$WM/__admin/mappings/$(cat "$idf")" >/dev/null || return 1
  rm -f "$idf"; echo "swap-off $stem"
}

(cd "$HERE/../.." && bash tools/m33-soak/scripts/stamp-guard.sh) || fail "stamp-precheck"
"$HERE/scripts/init-secrets.sh" "$RUN" || fail "init-secrets"
export SOAK_RUN_DIR="$RUN"
cd "$HERE/compose" || exit 2
docker compose up -d toxiproxy wiremock soakhost || fail "compose-up"
for _ in $(seq 1 90); do
  curl -fsS http://127.0.0.1:18080/healthz >/dev/null 2>&1 && break
  sleep 2
done
curl -fsS http://127.0.0.1:18080/healthz >/dev/null || fail "healthz"

EP_S=$(( 30 + 40 + WIN + 10 ))
TOTALMIN=$(( (N * EP_S) / 60 + 15 ))
K6CID=$(SOAK_MINUTES=$TOTALMIN SOAK_STRICT=0 docker compose --profile load run -d --rm \
  --label "m33-soak-run=$RUN" k6 2>>"$LEG") || fail "k6-run"
sleep 30
[ "$(docker inspect -f '{{.State.Running}}' "$K6CID" 2>/dev/null)" = "true" ] || fail "k6-died"
leg "HOLDRELEASE-K6-START cid=${K6CID:0:12} minutes=$TOTALMIN N=$N win=${WIN}s"
# Capture k6's stdout while it runs (the stop section reads this file): stdout
# only, the progress display is stderr. The summary prints just before k6 exits.
docker logs -f "$K6CID" > "$RUN/k6.log" 2>/dev/null &
K6LOGPID=$!

for i in $(seq 1 "$N"); do
  [ "$(docker inspect -f '{{.State.Status}}' m33-soak-soakhost-1 2>/dev/null)" = "running" ] \
    || fail "EP$i-host-dead"
  cp "$RUN/host-config/appsettings.json" "$RUN/appsettings.good.json" || fail "EP${i}-savegood"
  T0=$(date +%s)
  python3 -I -c 'import json,sys;p=sys.argv[1];d=json.load(open(p));d["CredProx"]["Credentials"]["idp-cc"]["TokenEndpoint"]="";json.dump(d,open(p,"w"),indent=2)' \
    "$RUN/host-config/appsettings.json" || fail "EP${i}-blank"
  leg "EP$i-L1 t=$T0 blanked=idp-cc.TokenEndpoint load5=$(awk '{print int($1)}' /proc/loadavg)"
  sleep 20
  head -c 400 "$RUN/appsettings.good.json" > "$RUN/host-config/appsettings.json" || fail "EP${i}-trunc"
  leg "EP$i-TRUNC t=$(date +%s) bytes=400"
  flipstub kv_gen2_kv2 >> "$LEG" 2>&1; flipstub kv_list_bumped >> "$LEG" 2>&1
  leg "EP$i-KVTICK t=$(date +%s) (root token fires against the incomplete file)"
  # RELEASE GATE: wait for the hold Error line (fires with the fault), then release.
  # Max 40 s extra, 2 s polls. The inception announcement is observed in the same
  # window but is NOT the key: it needs a rebuild after the fault and races the
  # trigger, so it lands late or never - the per-episode line reports both fields.
  GW=0; HOLDFOUND=0; ANNFOUND=0
  while [ "$GW" -lt 40 ]; do
    if docker compose logs --since "$(iso "$T0")" --no-color soakhost 2>/dev/null \
        | grep -q 'CredProx is holding registry rebinds'; then
      HOLDFOUND=1
    fi
    if [ "$ANNFOUND" = 0 ] \
        && docker compose logs --since "$(iso "$T0")" --no-color soakhost 2>/dev/null \
        | grep -q 'holds the YARP route table'; then
      ANNFOUND=1
    fi
    [ "$HOLDFOUND" = 1 ] && break
    sleep 2; GW=$((GW + 2))
  done
  if [ "$HOLDFOUND" = 1 ]; then
    leg "EP$i-HOLDGATE extra_wait=${GW}s gate=error-line hold-error-before-RELEASE=1 announcement-before-RELEASE=$ANNFOUND"
  else
    leg "EP$i-HOLDGATE-TIMEOUT extra_wait=${GW}s gate=error-line hold-error-before-RELEASE=0 announcement-before-RELEASE=$ANNFOUND (INVALID by the declared bar: released without a hold)"
  fi
  TC=$(date +%s)
  dropstub kv_gen2_kv2 >> "$LEG" 2>&1; dropstub kv_list_bumped >> "$LEG" 2>&1
  cp "$RUN/appsettings.good.json" "$RUN/host-config/appsettings.json" || fail "EP${i}-clear"
  rm -f "$RUN/appsettings.good.json"
  leg "EP$i-CLEAR t=$TC (RELEASE) load5=$(awk '{print int($1)}' /proc/loadavg)"
  sleep "$WIN"
  docker compose logs -t --no-color --since "$(iso $((T0 - 2)))" --until "$(iso $((TC + WIN + 3)))" \
    soakhost > "$RUN/episodes/ep$i.log" 2>/dev/null || leg "EP$i-LOGSLICE-FAIL"
  sleep 10
done

# ---- k6 deliberate stop + summary echo (never leave the traffic half to teardown) ----
# The run carries --rm: once it is gone the daemon can never serve its logs, so
# a docker logs AFTER the stop is a guaranteed dead step (measured: every prior
# run appended a 96-byte daemon error where k6's output should be). The stdout
# follow from launch already holds it; give the follower a beat to flush.
docker kill -s SIGINT "$K6CID" >/dev/null 2>&1
docker wait "$K6CID" >/dev/null 2>&1
sleep 1
kill "${K6LOGPID:-}" 2>/dev/null || true
# Wait the follower out before measuring its artifact: it is a separate process
# and a size or line count taken while it still writes measures a truncation.
wait "${K6LOGPID:-}" 2>/dev/null || true
K6LOGLINES="$(grep -cE '^(http_reqs|checks|http_req_duration|http_req_failed|scrub_miss):' "$RUN/k6.log" 2>/dev/null || true)"
K6SUM="summary-unread http_reqs=0 checks_pass=0 checks_fail=0 checks_total=0"
if [ -s "$RUN/k6-summary.json" ]; then
  K6SUM="$(python3 -I -c "import json,sys;d=json.load(open(sys.argv[1]))['metrics'];rq=d['http_reqs']['values'].get('count') or 0;cp=d['checks']['values'].get('passes') or 0;cf=d['checks']['values'].get('fails') or 0;print('http_reqs=%s checks_pass=%s checks_fail=%s checks_total=%s' % (rq, cp, cf, cp+cf))" "$RUN/k6-summary.json" 2>/dev/null)"
  [ -s "$RUN/k6-line.csv" ] \
    && K6SUM="$K6SUM columns=$(awk -F, 'END{printf "med=%s p95=%s p99=%s failed_rate=%s scrub_miss=%s", $2,$3,$4,$5,$6}' "$RUN/k6-line.csv")"
fi
leg "HOLDRELEASE-K6-STOPPED $K6SUM k6-log-bytes=$(wc -c < "$RUN/k6.log" 2>/dev/null || echo 0) k6-log-lines=$K6LOGLINES csv-bytes=$(wc -c < "$RUN/k6-line.csv" 2>/dev/null || echo 0)"
# Liveness: the audit denominator must be non-zero, or any zero-bad-number
# reading would be an empty-run artifact, never a green.
if printf '%s\n' "$K6SUM" | grep -qE 'http_reqs=0 |checks_total=0($| )'; then
  leg "HOLDRELEASE-LIVENESS-ZERO-DENOM (traffic never produced a checkable sample; this run's traffic numbers read nothing)"
else
  leg "HOLDRELEASE-LIVENESS denom-ok"
fi
grep -E '^(http_reqs|checks|http_req_duration|http_req_failed|scrub_miss):' "$RUN/k6.log" 2>/dev/null | tail -n 6 >> "$LEG"
if [ "${K6LOGLINES:-0}" -eq 0 ]; then
  leg "HOLDRELEASE-K6-CAPTURE-MISSING (k6.log holds no summary lines; the traffic numbers above come only from k6-summary.json)"
fi

leg "HOLDRELEASE-LEG-DONE $(date -u +%H:%M:%SZ)"

printf '%s\n' "HOLDRELEASE-GATE-STAT requested=$N gated=$(grep -c 'HOLDGATE extra_wait=' "$LEG") timeouts=$(grep -c 'HOLDGATE-TIMEOUT' "$LEG")" >> "$LEG"
leg "HOLDRELEASE-EVIDENCE $RUN"
if grep -q "^HOLDRELEASE-GATE-STAT requested=$N gated=$N timeouts=0$" "$LEG"; then
  leg "HOLDRELEASE-BAR PASSED (every release provably ran while the hold was engaged)"
else
  leg "HOLDRELEASE-BAR NOT-PASSED (see GATE-STAT; an ungated release invalidates the episode, per the bar declared at the top of this script)"
  exit 1
fi

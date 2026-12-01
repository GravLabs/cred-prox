#!/usr/bin/env bash
# M33 load gate — a green marker must assert the workload's EFFECT (plan §5.5).
# Usage: load-gate.sh <run-dir>
# The 2026-11-19 13:53Z run proved the old gate blind: every request was a 401 refusal
# and LOAD-GATE-OK printed anyway, because http_req_failed is transport-only in k6 1.x
# (a connection-refused GET keeps {passes:3, fails:0, rate:1}) and scrub_miss cannot
# miss what never reached a body. This gate fails unless ALL of:
#  1. k6 `checks` (literal per-request status 200): fails == 0, passes == http_reqs > 0.
#     Slice 4's multi-turn scenario makes one iteration issue four requests, so the
#     per-request counter http_reqs — not `iterations` — is the denominator everywhere.
#  2. SoakHost log: zero transform-set 4xx/5 refusals, caller-auth failure line count
#     within its budget (see term 2's note).
#  2b. SoakHost log CUMULATIVE: count of 'Proxying to' lines == k6 http_reqs exactly —
#      every request was proxied, and the host log was not silent (added after the
#      2026-11-19 4 h run's end-of-run derivation; the driver gate at that run carried
#      no host-side equality term, so whole-run coverage needed this derivation).
#  2c. SoakHost log CUMULATIVE: a positive count of vendor-side IdP token POSTs and
#      login-exchange POSTs through the proxy (whole-run witness; the WireMock journal
#      is a newest-kept RING and cannot speak for the earlier part of a 4 h run).
#  2e. Token-refresh CADENCE over the whole run (v5, lead ruling 2026-11-27): cumulative
#      host-log fetch counts per refresh path AND the product's own credprox.token.fetches
#      METRIC sums, both bounded against expectations derived from run-minutes.txt and the
#      cache periods (30/90/240/240 s). WireMock is deliberately NOT the instrument here:
#      its /__admin/requests/count answers from the same capped journal the ring reads
#      (proven 2026-11-27: 60 posts -> ring 50, count 50; s4-u1-wmcountcap experiment log).
#  3. WireMock journal (LAST WINDOW, v4): every STEADY scenario's proxied path seen
#     (cc, gen1, sse, hmac, jwt, tokx) — the proxied route is witnessed, not assumed.
#     v4 rule (2026-11-27): login/idp are cache-period events (90 s / 30 s refresh at
#     most) and the dump is a 30k-entry newest-kept RING (~6 min at full 2 h load) — the
#     ring CANNOT reliably carry them at multi-hour scale, so their presence is reported
#     for visibility but NOT required; term 2c's cumulative host-log counts carry their
#     whole-run truth. v3 required them and was only ever satisfiable at smoke scale —
#     the 2026-11-27 09:38Z 2 h run graded journal_login=0 off the ring plus a silent
#     0-byte fetch (run-soak.sh now prints JOURNAL-FETCH rc/http/bytes beside the file).
#     A missing or unparseable journal is a NAMED instrument RED (journal_unreadable),
#     never a python traceback posing as a product verdict.
#  4. scrub_miss sum == 0.
# Prints LOAD-GATE-OK with every number inline, or LOAD-GATE-RED with each failed term.
# Exit 0 / 1. Replayable against any finished run dir (e.g. for a RED witness).
set -u
RUN="${1:?usage: load-gate.sh <run-dir>}"
SUM="$RUN/k6-summary.json"
LOG="$RUN/logs/soakhost.log"
JOURNAL="$RUN/journal/wiremock.json"
[ -f "$SUM" ] || { echo "LOAD-GATE-RED reason=missing $SUM"; exit 1; }
[ -f "$LOG" ] || { echo "LOAD-GATE-RED reason=missing $LOG"; exit 1; }
[ -f "$JOURNAL" ] || { echo "LOAD-GATE-RED reason=missing $JOURNAL"; exit 1; }

RED=""

# --- term 1: checks vs iterations (the counter that caught the all-401 run)
read -r CP CF IT <<<"$(python3 -I -c "
import json
m = json.load(open('$SUM'))['metrics']
c = m.get('checks', {}).get('values', {})
it = m.get('http_reqs', {}).get('values', {}).get('count', 0)
print(c.get('passes', 0), c.get('fails', 0), it)
")"
# --- scrub witness comes from the CSV handleSummary ALWAYS writes: a k6 counter that
# never fires is absent from the summary JSON entirely, so the summary is not a valid
# zero-source for it. The line must also carry the two checks cols (old 6-col shape is
# the pre-fix format and cannot be gated on).
CSV="$RUN/k6-line.csv"
[ -f "$CSV" ] || { echo "LOAD-GATE-RED reason=missing $CSV"; exit 1; }
read -r CSVOK SCRUB <<<"$(awk -F, 'END{print ((NF>=8 && $6!="") ? "ok" : "bad"), $6}' "$CSV")"
[ "${CSVOK:-bad}" = "ok" ] || RED="$RED csv_incomplete_or_old_format"
[ "${SCRUB:-x}" = "0" ] || RED="$RED scrub_miss=$SCRUB"
[ "${IT:-0}" -gt 0 ] || RED="$RED requests=0"
[ "${CF:-0}" -eq 0 ] || RED="$RED checks_fails=$CF"
[ "${CP:-0}" -eq "${IT:-0}" ] || RED="$RED checks_passes=$CP!=iterations=$IT"

# --- term 2: host-side refusals must be zero (no pipefail; grep -c prints 0 on no-match).
# Two caller-auth info lines appear in the boot window of both 2026-11-19 runs (valid
# run: host-log lines 18 and 20, first Proxying-to at line 22; void run: the same
# constant 2 under 2 x 993,604). The request that emits them is not identified - the
# host logs no request path - so the allowance is an empirical boot constant, not a
# per-request-type rule. Positional rule (term 2d) governs everything after the first
# proxied request.
REFUSALS=$(grep -cE 'Not Proxying, a [45][0-9][0-9] response was set by the transforms' "$LOG")
NOTAUTH=$(grep -c 'was not authenticated' "$LOG")
[ "$REFUSALS" -eq 0 ] || RED="$RED host_transform_refusals=$REFUSALS"
# --- terms 2b/2c: cumulative host-log witnesses over the WHOLE run (the journal below is
# a newest-kept ring: at ~67 vendor req/s the 30k cap covers only the last ~7.5 min, so
# near-zero idp/login journal lines at a 4 h end can be legitimate with cached tokens —
# triage against these cumulative counts, never against a re-labeled journal value).
# 2b doubles as the log-non-silent assert: a log-level or wording drift collapses
# PROXY_TOTAL while k6's own checks stay green, and equality then goes red first.
# Measured on the 4 h 2026-11-19 run: PROXY_TOTAL 993599 == iterations 993599, buckets
# cc+gen1-bucket+sse summing to exactly that; mints 480 (one per 30 s refresh) and
# exchanges 160 (one per 90 s) — cache absorbs, the void 13:53Z run would print 0/0.
PROXY_TOTAL=$(grep -c 'Proxying to' "$LOG")
[ "$PROXY_TOTAL" -eq "$IT" ] || RED="$RED host_proxy_total=$PROXY_TOTAL!=requests=$IT"
MINTS=$(grep -c 'Start processing HTTP request POST http://toxiproxy:8003/idp/token' "$LOG")
EXCHANGES=$(grep -c 'Start processing HTTP request POST http://toxiproxy:8003/login/prod/login' "$LOG")
[ "$MINTS" -gt 0 ] || RED="$RED host_idp_mints=$MINTS"
[ "$EXCHANGES" -gt 0 ] || RED="$RED host_login_exchanges=$EXCHANGES"

# --- term 2e (v5, lead ruling 2026-11-27 09:46Z + 09:47Z cap experiment): CADENCE, not
# presence. Single-flight refresh under sustained load is a production property: one fetch
# per credential per cache period, no stampede, no starvation. Instruments are forced OUT
# of WireMock (count endpoint reads the capped journal - proven). (a) the cumulative host
# log carries per-path counts; (b) the product's own credprox.token.fetches METRIC flush
# cross-checks the grand total natively. Measured on the finished 2 h run at periods
# 30/90/240/240 s: exactly 240/80/30/30 over 7200 s. Bounds: +/-10% jitter plus boot
# allowance below/above; a single-flight break lands far above the upper bound.
JWT_FETCHES=$(grep -c 'Start processing HTTP request POST http://toxiproxy:8003/idp/jwt-token' "$LOG")
TX_FETCHES=$(grep -c 'Start processing HTTP request POST http://toxiproxy:8003/idp/tx-token' "$LOG")
MINUTES=$(cat "$RUN/run-minutes.txt" 2>/dev/null || echo 0)
read -r METS METF <<<"$(python3 -I -c "
import re
s = f = 0
for ln in open('$LOG', errors='replace'):
    m = re.search(r'METRIC credprox\.token\.fetches\|[^|]*\|(\w+) count=(\d+)', ln)
    if m:
        if m.group(1) == 'success': s += int(m.group(2))
        elif m.group(1) == 'failure': f += int(m.group(2))
print(s, f)
")"
if [ "${MINUTES:-0}" -le 0 ] 2>/dev/null; then
  RED="$RED cadence_minutes_missing"
else
  for spec in "idp:$MINTS:$((MINUTES*2))" "login:$EXCHANGES:$((MINUTES*2/3))" \
              "jwt:$JWT_FETCHES:$((MINUTES/4))" "tx:$TX_FETCHES:$((MINUTES/4))"; do
    nm="${spec%%:*}"; rest="${spec#*:}"; got="${rest%%:*}"; exp="${rest##*:}"
    lo=$((exp - exp/10)); hi=$((exp + exp/10 + 2))
    [ "$got" -ge "$lo" ] && [ "$got" -le "$hi" ] || RED="$RED cadence_$nm=$got out_of_bounds=$lo..$hi"
  done
  exp=$((MINUTES*2 + MINUTES*2/3 + MINUTES/4 + MINUTES/4))
  lo=$((exp - exp/10)); hi=$((exp + exp/10 + 4))
  if [ "$METS" -eq 0 ] && [ "$METF" -eq 0 ]; then
    # a host predating the v5 METRIC flush, or a silent listener - named, not silent
    RED="$RED metric_fetch_lines_missing"
  else
    [ "$METS" -ge "$lo" ] && [ "$METS" -le "$hi" ] || RED="$RED metric_fetch_success=$METS out_of_bounds=$lo..$hi"
  fi
fi

# --- term 3 (v4): the ring must show the six STEADY scenarios' proxied paths in its last
# window. login/idp stay in the printed keys for visibility but are not required — see the
# header term 3 note (ring capacity vs cache-period events; 2026-11-27 09:38Z incident).
# The real /__admin/requests dump keys requests by 'url' WITH query string (verified on the
# 2026-11-19 18:59Z smoke journal); older fixtures used 'path'. Accept both, strip the query.
JOUR=$(python3 -I -c "
import json
from collections import Counter
try:
    reqs = json.load(open('$JOURNAL')).get('requests', [])
except Exception:
    print('PARSE-FAIL'); raise SystemExit
def p_of(r):
    rq = r.get('request', {})
    p = rq.get('path') or rq.get('url', '')
    return p.split('?', 1)[0]
paths = Counter(p_of(r) for r in reqs)
want = {'/cc/echo': 0, '/gen1/echo': 0, '/login/prod/login': 0, '/sse/stream': 0,
        '/idp/token': 0, '/hmac/echo': 0, '/jwt/echo': 0, '/tokx/echo': 0}
for p in paths:
    if p in want:
        want[p] = paths[p]
print(' '.join(f'{p.split(chr(47))[1]}={want[p]}' for p in want))
")
if [ "${JOUR#PARSE-FAIL}" != "$JOUR" ]; then
  # instrument RED, named as such: the witness itself is unreadable (see the run log's
  # JOURNAL-FETCH line for rc/http/bytes of the fetch that produced this file).
  RED="$RED journal_unreadable_bytes=$(wc -c < "$JOURNAL" 2>/dev/null || echo NA)"
fi
# --- term 2d: positional caller-auth rule (replaces the old NOTAUTH<=login_calls budget,
# which compared a whole-run count to a last-window ring number this file itself bans for
# whole-run claims above, and whose void-run RED fired only via login_calls=0). Rule: zero
# auth lines after the first proxied request, plus a NAMED boot allowance for the boot
# window. A protected route that lost its key logs auth lines once traffic has started —
# caught directly here; with no proxy line at all (void shape) every auth line is "after".
GATE_VERSION=load-gate.v5-token-cadence
FIRST_PROXY_LINE=$(grep -m1 -n 'Proxying to' "$LOG" | cut -d: -f1)
FIRST_PROXY_LINE="${FIRST_PROXY_LINE:-0}"
if [ "$FIRST_PROXY_LINE" -gt 0 ]; then
  NOTAUTH_AFTER=$(tail -n +"$((FIRST_PROXY_LINE + 1))" "$LOG" | grep -c 'was not authenticated')
else
  NOTAUTH_AFTER=$NOTAUTH
fi
NOTAUTH_BOOT=$((NOTAUTH - NOTAUTH_AFTER))
[ "$NOTAUTH_AFTER" -eq 0 ] || RED="$RED caller_auth_after_first_proxy=$NOTAUTH_AFTER"
BOOT_AUTH_ALLOWANCE=2
[ "$NOTAUTH_BOOT" -le "$BOOT_AUTH_ALLOWANCE" ] || RED="$RED caller_auth_boot=$NOTAUTH_BOOT>allowance=$BOOT_AUTH_ALLOWANCE"
if [ "${JOUR#PARSE-FAIL}" = "$JOUR" ]; then
  # required set = the six steady paths; login/idp are ring-optional (v4, header term 3)
  for pair in $JOUR; do
    case "$pair" in login=*|idp=*) continue ;; esac
    n="${pair#*=}"
    [ "$n" -gt 0 ] || RED="$RED journal_${pair}"
  done
fi

if [ -n "$RED" ]; then
  echo "LOAD-GATE-RED$RED cadence[idp=$MINTS,login=$EXCHANGES,jwt=$JWT_FETCHES,tx=$TX_FETCHES,fetch_success=$METS,fetch_failure=$METF] journal[$JOUR] checks_pass=$CP checks_fail=$CF iterations=$IT scrub=$SCRUB auth_after=$NOTAUTH_AFTER auth_boot=$NOTAUTH_BOOT/$BOOT_AUTH_ALLOWANCE gate=$GATE_VERSION"
  exit 1
fi
# Every number on the OK line is the MEASURED value — a marker must never print a
# constant 0 for a term it computed (the 2026-11-19 run logged 2 boot-window auth
# lines before the first proxy and 0 after; the line shows both openly). The gate=
# field names the rule set so replay lines from different gate versions never read alike.
echo "LOAD-GATE-OK checks_pass=$CP/$IT host_refusals=$REFUSALS caller_auth_failures=$NOTAUTH host_proxy_total=$PROXY_TOTAL host_mints=$MINTS host_exchanges=$EXCHANGES cadence[idp=$MINTS,login=$EXCHANGES,jwt=$JWT_FETCHES,tx=$TX_FETCHES,fetch_success=$METS,fetch_failure=$METF] journal[$JOUR] scrub=$SCRUB auth_after=$NOTAUTH_AFTER auth_boot=$NOTAUTH_BOOT/$BOOT_AUTH_ALLOWANCE gate=$GATE_VERSION"

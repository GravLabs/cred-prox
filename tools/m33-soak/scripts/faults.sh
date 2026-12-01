#!/usr/bin/env bash
# Fault lever per plan §5.5 - one subcommand per lever, `set` before the run window and
# `clear` after; each prints the PRE-STATED expectation it will be judged against.
# Recovery measurement = k6 error rate back to baseline + stats.csv socket count back to
# the warm-up band (both read from the run dir, not from this script).
set -u
TOXI=http://127.0.0.1:8474
WM=http://127.0.0.1:18081
RUN="${SOAK_RUN_DIR:?set SOAK_RUN_DIR to the run dir}"
ACTION="${2:-}"

expect() { echo "EXPECTATION: $1"; }

MAP="$(cd "$(dirname "$0")/../wiremock/mappings" && pwd)"
# Stub-swap lever. Attempt #2 triage: WireMock 3.9.2 has NO scenario-force endpoint -
# POST /__admin/scenarios answers 404 and forced state cannot be PUT back (only states
# inside possibleStates are accepted, Started/normal are not) - so every scenario-gated
# fault silently no-op'd (journal 100% 200s). Flip = POST a priority-override copy of the
# mapping file; clear = DELETE by the persisted id. Sabotage-probed live on 3.9.2:
# 429+Retry-After<->200, 500, skew expires_in -30<->positive, kv2<->kv1 bodies deep-equal.
flipstub() { # flipstub <mapping-file-stem>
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
  local stem="$1"
  local idf="$RUN/faults/.stub-$stem.id"
  [ -s "$idf" ] || { echo "swap-off $stem FAILED: no persisted stub id"; return 1; }
  curl -fsS -X DELETE "$WM/__admin/mappings/$(cat "$idf")" >/dev/null || return 1
  rm -f "$idf"; echo "swap-off $stem"
}
toxic() { # toxic <proxy> <name> <type> <json-attrs>
  curl -fsS -X POST "$TOXI/proxies/$1/toxics" -H 'Content-Type: application/json' \
    -d "{\"name\":\"$2\",\"type\":\"$3\",\"attributes\":$4,\"toxicity\":1.0}" >/dev/null
  echo "toxic $2 on $1"
}
untoxic() { curl -fsS -X DELETE "$TOXI/proxies/$1/toxics/$2" >/dev/null; echo "toxic $2 off $1"; }

case "$1" in
  idp-slow)
    [ "$ACTION" = set ] && { expect "fault 1: single-flight holds (one /idp/token per key per window); documented 502 shape on exhaustion"; toxic idp lat latency '{"latency":900,"jitter":100}'; } || untoxic idp lat ;;
  idp-down)
    [ "$ACTION" = set ] && { expect "fault 1: callers get credential_unavailable 502; at recovery <=2 token requests per key (no herd)"; toxic idp dead reset_peer '{"timeout":0}'; } || untoxic idp dead ;;
  vendor-429)
    if [ "$ACTION" = set ]; then
      expect "fault 2: cluster pauses ~= Retry-After 5s (+/-1s) then lifts; no silent retries in the journal"; flipstub vendor_429
    else dropstub vendor_429; fi ;;
  vendor-5xx)
    if [ "$ACTION" = set ]; then
      expect "fault 3: breaker opens at 50% failure ratio -> 503; half-open probes exactly at configured count; closes after successes"; flipstub vendor_5xx
    else dropstub vendor_5xx; fi ;;
  reset-mid)
    [ "$ACTION" = set ] && { expect "fault 4: clean failures within attempt timeout, no hang; sockets back to baseline <=60s after clear"; toxic vendor tmo timeout '{"timeout":250}'; } || untoxic vendor tmo ;;
  clock-skew)
    if [ "$ACTION" = set ]; then
      expect "fault 7: near/past-expiry tokens refresh, zero 401s at vendor, refresh stays single-flight"; flipstub idp_token_skew
    else dropstub idp_token_skew; fi ;;
  rotate)
    # fault 6 (design decision): rotate the KV-backed value on the stub - the REAL provider
    # (1.3.2 AddAzureKeyVault, ReloadInterval polling, transport-swapped to this stub) must
    # pick the rotated value on its next tick. The config-rebind variant stays as the
    # secondary witness under reload-mix (file watcher).
    # B3 fix (design decision): swapping only the per-secret stub never reached the provider - it
    # polls the LIST and re-fetches a secret only when attributes.updated changes. Set order:
    # per-secret first (so the re-fetch serves kv2), then the bumped list (triggers it).
    # Clear order: per-secret first again (so the revert re-fetch serves kv1), then the list.
    if [ "$ACTION" = set ]; then
      expect "fault 6: KV rotation lands on the next ReloadInterval tick (~10s+poll jitter); minted tokens keep working to expiry; no 401 storm; stale (kv1) value stops appearing on new gen2 requests after at most 2 ticks; one per-secret GET per flip"
      flipstub kv_gen2_kv2 && flipstub kv_list_bumped
    else
      expect "fault 6 recovery: gen2 error rate back to baseline; provider journal (host log) shows one reload around the flip, no polling storm"
      dropstub kv_gen2_kv2 && dropstub kv_list_bumped
    fi ;;
  reload-mix)
    # fault 5: atomic swap of secret AND allow-list for caller-b in one file write.
    # Doubles as the secondary config-rebind witness for rotation (design decision 2026-11-08: keep cheap).
    [ "$ACTION" = set ] && {
      expect "fault 5: journal pairs (gen tag, matching secret) only - zero mixed pairs; failed rebind keeps serving"
      python3 -I - "$RUN" <<'PY'
import json, secrets, sys, pathlib
run = pathlib.Path(sys.argv[1]); p = run / "host-config" / "appsettings.json"
conf = json.loads(p.read_text())
new = "soak-mixed-" + secrets.token_hex(16)
conf["CredProx"]["Secrets"]["vendor-gen1-key"] = new
ops = conf["CredProx"]["Callers"]["caller-b"]["Operations"]
if not any(o.get("Route") == "gen2" for o in ops):
    ops.append({"Route": "gen2", "Methods": ["GET"]})
p.write_text(json.dumps(conf, indent=2))
with (run / "sentinels.txt").open("a") as f: f.write(new + "\n")
print("REBOUND gen1 secret + caller-b allow-list")
PY
    } || expect "fault 5 recovery: allow-list settled (caller-b may use gen2), no mixed pairs in journal" ;;
  slowloris)
    [ "$ACTION" = set ] && { expect "fault 8: normal callers p95 <= +20%; refused extra sockets, not thread exhaustion"; nohup python3 "$(dirname "$0")/slowloris.py" --sockets 64 --seconds 120 > "$RUN/logs/slowloris.log" 2>&1 & echo "slowloris started pid $!"; } || pkill -f slowloris.py ;;
  vendor-slow)
    [ "$ACTION" = set ] && { expect "vendor slow: stub latency 31s exceeds default AttemptTimeout 30s -> attempts fail on attempt-timeout with the credprox problem shape, breaker opens (>=4 failures >=50% per 10s) -> 503 during BreakDuration; after clear error rate back to baseline and sockets to warm-up band <=60s"; toxic vendor sll latency '{"latency":31000,"jitter":0}'; } || untoxic vendor sll ;;
  vendor-down)
    [ "$ACTION" = set ] && { expect "vendor down: proxy resets the connection -> callers get the upstream-failure problem shape immediately (no multi-second hangs), breaker opens; after clear error rate back to baseline and sockets back to band"; toxic vendor dead reset_peer '{"timeout":0}'; } || untoxic vendor dead ;;
  idp-5xx)
    if [ "$ACTION" = set ]; then
      expect "token 5xx: /cc callers get credential_unavailable 502; refresh stays single-flight (journal: at most one POST /idp/token per key per attempt, no herd); zero unhandled 500s"
      flipstub idp_token_5xx
    else dropstub idp_token_5xx; fi ;;
  idp-malformed)
    if [ "$ACTION" = set ]; then
      expect "token malformed: 200 with no access_token -> parse failure contained -> credential_unavailable 502 to callers, zero unhandled 500s, fetch failure visible operator-side per attempt"
      flipstub idp_token_malformed
    else dropstub idp_token_malformed; fi ;;
  idp-timeout)
    [ "$ACTION" = set ] && { expect "token timeout: idp connection stalls then proxy-severs at 1.5s -> credential_unavailable 502 shape, no caller-side hang beyond ~2s, sockets recover on clear"; toxic idp tmo timeout '{"timeout":1500}'; } || untoxic idp tmo ;;
  kv-outage)
    if [ "$ACTION" = set ]; then
      expect "KV outage: vault stub answers 500 -> provider rebind fails VISIBLY while minting continues on cached values; zero caller failures; after clear polling resumes at normal cadence"
      flipstub kv_list_5xx && flipstub kv_secret_5xx
    else dropstub kv_list_5xx && dropstub kv_secret_5xx; fi ;;
  badconfig)
    # Two levers in one window (lead ruling 2026-11-27 17:15Z). Lever 1 at set: a
    # parse-OK-but-bind-failing change - blank a required field; the binder throws
    # OptionsValidationException, the provider logs keeping the previous registry, and
    # minting keeps succeeding on that previous registry. Lever 2 at +45s (inside the
    # load window, the d7 restart pattern): a truncated (unparseable) save - the file
    # provider absorbs a throwing reload and does NOT fire OnReload, so no change token
    # reaches CredProx and NO rebind fires; the SoakHost recipe logs the failed reload.
    # Both levers need the polling file watcher (compose env): a single-file bind mount
    # never raises inotify in-container (slice-4 §3 input 4).
    if [ "$ACTION" = set ]; then
      expect "bad config on reload: lever 1 parse-OK-but-invalid appsettings (idp-cc TokenEndpoint blanked) -> operator line failed to rebind ... keeping the previous registry, naming the error type; ZERO caller failures during lever 1 because the previous registry still serves idp-cc. Lever 2 at +45s truncated unparseable save -> recipe line failed to reload with ... keeping the running configuration, plus the library's own Error failed to load naming the file and error type; still ZERO caller failures; NO rebound line between lever 2 and the clear. Lever 3 at +75s KV-stub rotation while the file is STILL broken: the provider's next ReloadInterval tick fires the root token against the incomplete configuration -> the completeness hold answers it: one Warning Configuration is incomplete, ZERO rebound lines through the rest of the window, minting still ZERO caller failures on the kept registries and secrets. After clear exactly one Information loaded cleanly again, then the rebound line(s) as the restored config serves again"
      cp "$RUN/host-config/appsettings.json" "$RUN/appsettings.good.json" && python3 -I -c 'import json,sys;p=sys.argv[1];d=json.load(open(p));d["CredProx"]["Credentials"]["idp-cc"]["TokenEndpoint"]="";json.dump(d,open(p,"w"),indent=2)' "$RUN/host-config/appsettings.json" && echo "badconfig-injected (idp-cc TokenEndpoint blanked: parses, will not bind)" || { echo "badconfig-lever1-FAILED"; exit 1; }
      ( sleep 45; head -c 400 "$RUN/appsettings.good.json" > "$RUN/host-config/appsettings.json"; echo "badconfig-truncated $(date -u +%H:%M:%SZ) (400-byte truncated save: unparseable, recipe must log, no rebind may fire)" ) >> "$RUN/faults/fault-log.txt" 2>&1 &
      # Third lever (lead ruling 2026-11-27 18:03Z): the production shape - one bad save,
      # then the Key Vault poll tick. The real AddAzureKeyVault provider (ReloadInterval
      # ~10s against the WireMock stub) must hit its tick WHILE the truncated file is held
      # incomplete; the completeness hold must swallow the resulting root-token reload.
      # Same stub-swap order as the rotate lever: per-secret first, then the bumped list.
      ( sleep 75; { flipstub kv_gen2_kv2 && flipstub kv_list_bumped && echo "badconfig-kvtick $(date -u +%H:%M:%SZ) (KV stub rotated while the file is broken: the next provider tick fires the root token - hold must swallow it, no rebound may fire)"; } || echo "badconfig-kvtick-FAILED" ) >> "$RUN/faults/fault-log.txt" 2>&1 &
    else dropstub kv_gen2_kv2 >/dev/null 2>&1; dropstub kv_list_bumped >/dev/null 2>&1; cp "$RUN/appsettings.good.json" "$RUN/host-config/appsettings.json" && echo "config restored" && rm -f "$RUN/appsettings.good.json"; fi ;;
  *) echo "usage: faults.sh {idp-slow|idp-down|vendor-429|vendor-5xx|reset-mid|clock-skew|rotate|reload-mix|slowloris|vendor-slow|vendor-down|idp-5xx|idp-malformed|idp-timeout|kv-outage|badconfig} {set|clear}"; exit 2 ;;
esac

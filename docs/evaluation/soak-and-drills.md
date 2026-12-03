# Soak and failure-drill evaluation (M56 slice 4)

Evaluated on branch `m56-soak`, tips `f4ce478` (soak), `cd262f0` (drills, after a
drill-driver instrument fix at `94d8cc0`) and `669e572` (bad-config re-drill), recorded
through `e879573`. The commit tips differ; the `src/` tree does not — identical at every
measured tip `f4ce478 = ec21383 = 94d8cc0 = cd262f0 = 669e572 = e879573`
(`1392835009b81d60f9b112a9c0ee6505aa5f88d1`), so every soak, drill and intermittent leg
measured the same library bytes as the final candidate: attribution stands by content
identity, not by tip equality. The image
under test was built from packed NuGet output of these tips and stamp-guarded
(`STAMP-GUARD-OK … dlls=5`) before every heavy leg. Every number below is quoted from the
run logs' own summary lines; the builder's run archive (driver logs, per-run k6 logs,
fault logs, host log slices, sentinels and manifests) is delivered alongside this slice's
handoff and was secret-scanned clean, each scan preceded by its own planted-canary
positive control (45/45 patterns caught, `missing_patterns=[]`).

Unit 3's intermittents findings are in §4; the stale-bytes context pass named there is
recorded as context only, per the lead's ruling, and is not evidence.

## 1. Two-hour release-shape soak

Stack: `soakhost` (packed packages, net10.0) + toxiproxy + wiremock under compose; k6
profile "v5" cadence 240/80/30/30, 40 VUs across eight scenarios (cc, gen1, hmac, jwt,
login, sse, tokx, turns), 2 h, 242 collector rows at 30 s intervals. Accepted run:
`SOAK2H-RERUN-RC=0`, gate `LOAD-GATE-OK checks 568807/568807 cadence 240/80/30/30
fetch_success=380`, `SECRET-SCAN-OK` (canary positive control 45/45). The first
gate-RED run of this milestone was triaged as an instrument mismatch before this run;
the numbers below are from the accepted run only.

Unit convention: byte figures are as emitted by the collector/eval tool, MB = 10⁶ bytes.

### Throughput and correctness

| Quantity | Value |
| --- | --- |
| Interval rows / span | 242 / 7201 s |
| Proxy-served requests (collector) | 568,807 |
| k6 requests / iterations | 568,807 / 547,204 |
| k6 checks passed / failed | 568,807 / 0 |
| k6 `http_req_failed` rate | 0 |
| Scenario buckets (cc/gen1/login/sse/hmac/jwt/tokx) | 302,402 / 208,802 / 0 / 14,401 / 14,400 / 14,401 / 14,401 |
| Metered in_tokens (formula vs final, delta) | 4,312,939 / 4,312,939 / 0 |
| Metered out_tokens (formula vs final, delta) | 6,472,961 / 6,472,961 / 0 |
| Collector rejects / read-failures (all rows) | 0 / 0 |
| Per-interval request delta (min/max, zero-rows) | 2,316–2,377 / 0 |
| Verdict | `EVAL2H-VERDICT PASS` (totals exact, proxy==requests, zero rejects, zero read-failures, slopes finite, no stall, error rate zero) |

### Resource slopes over 2 h (per second, quarter means)

| Counter | slope B/s | quarter means | last/first |
| --- | --- | --- | --- |
| rss_bytes | −2,049.3 | 82.43 / 53.67 / 76.87 / 69.03 MB | 0.837 |
| heap_bytes | +240.5 | 20.06 / 17.67 / 20.35 / 19.69 MB | 0.982 |
| gen2_bytes | +254.9 | 2.83 / 4.21 / 5.19 / 3.84 MB | 1.357 |
| threads | +0.0001 | 20.58 / 21.42 / 21.42 / 21.36 | 1.038 |
| tcp_established | +0.0001 | 42.35 / 42.60 / 42.65 / 42.89 | 1.013 |
| handles | +0.0006 | 340.15 / 340.70 / 342.33 / 342.89 | 1.008 |

After the run, a forced final GC left `heap_bytes=2,994,176 gen2_bytes=2,183,280
loh_bytes=491,768 pinned_objects=2` against the final live-row heap of 18,341,888 B —
the retained set is small and the RSS slope is negative. The gen2 quarter means are
allocation throughput under a steady load, not a growth signal: last quarter is below
the third, and threads/tcp/handles are flat within ±4%. No leak signal in 2 h.

## 2. Failure drills

One fresh stack per drill set, 3 min fault window + 3 min recovery window per drill at
20 VUs, order d1–d7. Each drill ran against its pre-declared expectation (written into
the driver log before launch); "caller" is what k6 observed, "operator" is host
log/metric visibility, "recovery" is the post-clear window. Per-drill secret scans
`CANARY-dX-CAUGHT → … → SCAN-ZERO` all held; `FINAL-SCAN-ZERO`.

`checks` lines below are k6's own per-window summary (`passes/fails` of all assertions
in the window); request-failure counts are `http_req_failed`.

### d1 — vendor slow (31 s stub vs 30 s shipped attempt-timeout)

Expectation: attempts die on the attempt-timeout with the problem shape; **breaker
opens (≥4 failures ≥50%/10 s) → 503 during 5 s breaks**; no caller hangs beyond ~31 s;
breaker transitions and vendor fetch failures visible operator-side; recovery to
baseline.

Observed: 240 requests in the window, every one ~30 s (avg 30,007 ms, max 30,207 ms —
bounded at the timeout, no hang beyond ~31 s), all 240 checks failed with the timeout
shape (audit `status=504`, 240/240). **The breaker never opened**: the witness is the
per-request audit stream (`credprox.proxied_call` status counts) — 200=14,224, 499=3,
504=240, **503=0**; an opened breaker puts 503s in the window, and d2/d3 show exactly
that pattern. Recovery window: 14,224/14,224 checks
passed, p95 5.9 ms.

**Verdict: FAIL against the pre-declared text (caller+operator), recovery PASS.** This
is a product defect, accepted as such and scheduled as a separate slice (4b), not fixed
here. Mechanism: the attempt-timeout strategy is registered **above** the breaker
(`plainPipeline = .AddTimeout(…).AddPipeline(breaker)`, `ClusterResilienceRegistry.cs`
≈:78–81), so `TimeoutRejectedException` never reaches the breaker; and inside the
breaker a timed-out attempt surfaces as an `OperationCanceledException` with
`IsCancellationRequested == true`, which fails the guard clause
`OperationCanceledException when !cancellationToken.IsCancellationRequested` (≈:121)
and falls to `_ => false` — timeouts add throughput, never failures. The `IsTransient`
doc-comment claims timeouts are transient; comment and behavior disagree.

### d2 — vendor down

Caller: immediate fast-fail — 14,229 requests, `checks 0/14,229`, p95 1.3 ms, max
411 ms; no multi-second hangs; breaker opened — audit witness: 503=14,117 break
responses against 200=18,390 and 502=329 across the drill log. Recovery: 14,226
requests, `checks 14,009/217` — the 217 are the breaker's half-open-probe period
(~34 probes per break cycle until close), then baseline. **Caller PASS, recovery PASS;
operator element FAIL** (the 503 break pattern in the audit stream is the only
operator-visible signal — see §3 item 2).

### d3 — vendor 50 % 5xx

Caller: 14,228 requests, `checks 33/14,195` (502 problem shape + 503 breaks; audit
witness 503=14,153, 500=292, 200=18,372), recovery
`checks 13,974/250` (half-open period), p95 5.1 ms. **Caller PASS, recovery PASS;
operator element FAIL** (transitions unlogged; half-open probe count and close are
invisible operator-side).

### d4a/d4b/d4c — identity-provider 5xx / malformed 200 / timeout

All three: zero unhandled 500s host-side; affected routes get the 502 problem shape
(the audit `rejected_call` lines carry `status=502`: 6,700 / 7,560 / 6,049 per drill,
each exactly that drill's rejected-call count; their proxied-call lines are all 200);
minting resumes after clear. Single-flight: the journal's `/idp/token` POST counts
(32 / 36 / 24) are **lower bounds** — the host logs record more fetches than the journal
captured (40 / 44 / 32) — with at most one token POST in any 1-second window, and every
fetch carries the host's client credential, so the journal cannot separate caller keys
at all. "No herd" is carried instead by the end-of-run metric flush: per credential,
fetches (success+failure) equal cache misses exactly — idp-cc 175/175, login-acme
57/57, vendor-jwt 22/22, vendor-tx 29/29.

| Drill | Fault window checks | p95 / max (ms) | Recovery checks |
| --- | --- | --- | --- |
| d4a idp-5xx | 7,607 pass / 6,620 fail | 3.3 / 256 | 14,151 / 80 |
| d4b idp-malformed | 6,666 / 7,560 | 2.7 / 206 | 14,231 / 0 |
| d4c idp-timeout | 6,971 / 5,965 (12,936 reqs) | 201.5 / 6,019 | 14,144 / 84 |

**All three PASS** (caller+operator+recovery) against their pre-declared text; d4c's
proxy severs the IDP call at 1.5 s and the p99 (1,453 ms) reflects that.

### d5 — key-vault outage (cached secret values)

Caller: **zero caller failures through the whole outage** — fault window `checks
14,225 pass / 0 fail`, recovery `14,230 / 0`; cached values kept minting tokens.
Operator: the expected failed-rebind line never appears, and cannot: the Azure Key Vault
Configuration assembly (1.3.2) has **no logging dependency at all** (verified against
the assembly's references), so its reload-poll failures are silent by construction.
**Caller PASS; the operator visibility gap is accepted and documented** (slice 4b
input), not a caller-side failure.

### d6 — bad configuration (blank `TokenEndpoint` in one credential)

Caller: zero failures in both the original drill (`checks 14,230/0` window,
`14,230/0` recovery) and the fresh re-drill at `669e572` (`14,224/0`, recovery
`14,228/0`). Host alive and serving the previous registry throughout.
Operator: the expected "failed to rebind … keeping the previous registry" line is
**unreachable in this deployment shape**, for two distinct causes established by
follow-up probes (§3):

1. **.NET `FileConfigurationProvider` reload semantics** (release/10.0 source): on a
   malformed file the provider's load throws, the reload path catches it and
   **replaces `Data` with an empty dictionary**, wraps the failure, and **rethrows
   before `OnReload` fires** — with no `OnReloadException` subscriber the token never
   fires, the merged configuration transiently loses the file's section, and the next
   good save wholesale-replaces `Data` and fires `OnReload` normally. One malformed
   save therefore does **not** poison reload until restart (confirmed live, below).
2. **The container mount shape**: the host config is bind-mounted as a single file at
   `/app/appsettings.json`. The .NET file watcher watches the **parent directory**; a
   file that is itself a mount point produces no child events there, so inotify-based
   reload never fires from either side of the mount. An in-container probe proved the
   bytes change (grep confirms the edit) with zero reload events, and its own positive
   control failed too — reload is dead from **both sides** in this shape.

With the polling watcher enabled (`DOTNET_USE_POLLING_FILE_WATCHER=1`, environment-only
override, same single-file mount, host-side edits): a good change **rebinds** (control:
4 rebind lines vs 0 baseline); the malformed save adds no line (by design, cause 1);
the next good save rebinds again (8 > 4) and the restore rebinds (12), host alive
throughout. So reload survives a malformed save; the silence in the bad window is a
**visibility gap**: no CredProx line is emitted while the provider's data is empty, and
an operator cannot tell a broken file from a quiet one (slice 4b input).
**Caller PASS; operator element FAIL (gap documented); recovery PASS.**

### d7 — restart under load

Fault window: 83 failed requests — connection refusals confined to the seconds of the
stop — and nothing else; healthz back within the window; recovery window `checks
14,229 / 0`. Collector counters reset at restart (in-process collector; expected by
design, recorded so it is not misread as data loss). **PASS.**

## 3. Slice 4b inputs (recorded here, no fix in this slice)

> **Resolved in slice 4b** — items 1–4 landed in `5c02de9` (attempt timeouts count),
> `45e8b4d` + `cb8ec21` (breaker transitions visible, host prints the counters),
> `fbc0491` (malformed save gets one visible line, never `Ignore`), and `6888bcb`
> (mount-shape and Key-Vault-polling docs). Item 5 stays silent by construction and
> is named as an accepted gap. The drill verdicts against the declared text and the
> fixed d6 behavior: §6.

1. **Breaker ignores attempt timeouts** (d1): strategy order puts the timeout above
   the breaker and the OCE guard discards timed-out attempts — a sustained-slow vendor
   never trips the breaker. Comment/behavior mismatch in `IsTransient`.
2. **Breaker transitions are invisible operator-side**: no breaker metric appears
   anywhere in the delivered artifacts (0 occurrences in the host, drill and driver
   logs; the stats row carries 15 columns — 7 `prox_*` and 8 host/GC — and no
   resilience column (the CSV header line is written only when the file is fresh,
   so delivered copies may carry none); the
   end-of-run metric flush is 16 lines, all `credprox.token.*`). Transitions are
   inferable only from outcome streams (the 503 pattern in the audit stream); half-open
   probes and close have no metric and no log line (zero `ILogger` usage in the
   resilience layer).
3. **A malformed config save is operator-silent**: no line is emitted while provider
   data is cleared during the failed reload; broken and quiet are indistinguishable.
4. **Docs item — config reload in containers depends on the mount shape**: a
   single-file bind mount (and Kubernetes ConfigMap `subPath` mounts, which never
   update at all) gives **no** reload. What works, and was tested here: mount the
   config **directory**, or set `DOTNET_USE_POLLING_FILE_WATCHER=1`.
5. **Azure KV reload silence** (d5): failed vendor polling for refreshed secrets is
   silent by construction (dependency-free configuration provider).

## 4. Intermittents

Three legs, run sequentially at tip `669e572` (one heavy run at a time); each leg's budget
and expectations were pre-declared in its driver log before launch, and every number below
is that log's own marker line. Run-dir copies are archived in the builder's evidence archive
(`s4-u3-e23-run/`, `s4-u3-e1b-run/`; original `/tmp/m33-e23-*`, `/tmp/m33-e1b-*` were the
live dirs).

### E1 — ClusterThrottle transport flake (two whole-suite sightings)

Watched shape: `ClusterThrottle_RefusesPartOfABurst` failing with a ~2 s transport error
(`response ended prematurely` / `An error occurred while sending the request`).

*First pass VOID — context only, not evidence.* The initial loop (10 fixture runs, 10
serialized-burst runs, 1 whole-suite) at 14:35Z ran against **stale library bytes**:
`LoadedLibraryStampTests.EveryBinCarriesTheCandidateLibraryBytes` caught every smoke/sample
bin carrying stamp `0.15.3-dev+a54182d` — an ancestor three source files behind this tip —
while the checkout was `669e572`. Cause: the in-tree package feed's version string carries
no commit identity, so the shared NuGet cache's extracted `0.15.3-dev` copies won over the
current tree on rebuild (identical-version hit). The lead ruled those legs context only.
The serialized-burst separator did run in that pass and is context here too: 3–4 `429`
refusals per sequential run, **zero transport exceptions** in any of them.

*E1B — the counting pass.* The rerun driver repacks `src/*` into the feed at this tip,
evicts the `credprox*` cache copies, rebuilds, and gates on the stamp cell **before any
leg counts**: `E1B-PREFLIGHT rc=0 … Passed: 1` (stamp green at this tip), then
`E1B-FIX-1/2 rc=0 failed=0 sig=0` and `E1B-SUITE-1 rc=0 … Failed: 0, Passed: 121` and
`E1B-SUITE-2 rc=0 … Failed: 0, Passed: 121`, both `sig=0` (zero transport signatures),
`E1B-STOP=0` at 15:02:18Z.

**Verdict: open-with-tried.** The watched transport shape did not reproduce on correct
bytes (2 whole-suite + 2 fixture runs); the refusal behavior itself is deterministic
(`429`s reproduce in every concurrent shape tried), and the serialized-burst separator
showed no proxy-side socket-close signal (no (a)-candidate). Both original sightings
remain unreproduced; per pre-declared budget there are no chase-reruns.

### E2 — battery under contention (the recurrence path, exercised)

The original `1-of-2661 @ 423860c` sighting stays deliberately unnamed (prior ruling) and
**stays open-with-tried, carried to the go/no-go known-gaps list**. E2 repeated the shape
that produced it — three concurrent pairs of the full `CredProx.Tests` battery, 6 runs,
trx on every run. Recurrence was namable, and two runs were named:

1. `e2-1-b` — `LiveTestsLayerParityTests.ListTests_AllEqualsOfflinePlusLive_CountsFromOutputNotConstants`.
   Instrument timing, not product: the cell's own nested `dotnet test --list-tests` rebuild
   lost an obj-file lock to its concurrent sibling. Trx message (absolute paths elided):
   `dotnet test --list-tests (unfiltered) exited 1 … error MSB4018: The
   "DefineStaticWebAssets" task failed unexpectedly. … System.IO.IOException: The process
   cannot access the file '[…]/obj/Release/net10.0/rjsmrazor.dswa.cache.json' because it is
   being used by another process.`
2. `e2-3-b` — `ScrubbingPoolTests.DisposeDuringBatchCopy_NeverReRentTheLiveBatch_SseStream`.
   This cell is in the ScrubbingStream candidate family, so it was checked hardest: what
   failed was its **own liveness guard**, not the never-re-rent assertion. Trx message:
   `R1 stress liveness: 0 disposes landed inside a read window — the stress never
   exercised the mid-copy dispose (plan §8.6).` Under CPU starvation from the concurrent
   pair the stress missed its own read window. **No attribution to ScrubbingStream.**

The other four runs were `2755/2755`. **Verdict:** both failures are instrument-timing
artifacts of deliberately contended runs (known host behavior: batteries flake timing
cells when run concurrently — practice stays one battery at a time); no library invariant
failed. The trx path did its job: any recurrence is now named, which the original
sighting was not.

### E3 — 23 fuzz deaths with signal 2 (target `sseusageopenai`)

The first replay of these 23 inputs passed each seed file as ARGV. The harness takes the
target from argv and reads the body from STDIN (`Program.cs` header documents this exact
trap from 2026-11-26), so that replay ran 23 empty inputs — its `clean=23` proved
nothing, and this section's earlier wording (teardown-SIGINT explanation, "closed as a
harness issue") is withdrawn.

Committed-shape witness at this tip: `tests/CredProx.Fuzz/replay-sig02.sh` feeds each
seed on STDIN with canary controls in the same batch (canary body on STDIN must die with
the canary message; the same file as ARGV with empty stdin must survive silently; empty
stdin must survive); witness log `s4-u4-e3witness-20261127.log`, `E3C-*` markers. The 23
inputs are the F-8 value-kind shapes (string-valued `*_tokens`), sha256-multiset-identical
to the committed corpus `tests/CredProx.Fuzz/corpus/sseusageopenai/crash-01..23`. Their
cause is proven, not hypothesized: replayed on the same STDIN shape against pre-F-8
library bytes (`423860c`) by an independent reviewer instrument
(`rev-e879573/e3prefix-driver.log`), **23/23 die with rc=134** — `InvalidOperationException`
(element of type 'Number' required, target has type 'String' — 21 inputs — or 'Array':
crash-02 and crash-21 carry an array value at `prompt_tokens`; same exception, same site) at
`OpenAiSseUsageReader.ApplyUsage:333`. At this tip the identical shape is 23/23 clean:
these are inputs the F-8 value-kind guard made survivable — real regression subjects,
not phantom deaths.

**Open residual (known-gaps, not a clean bill):** the container leg recorded these
deaths as `sig:02` where direct replay of the same inputs produces SIGABRT (6). The
signal-code discrepancy is unexplained and remains open.

## 5. Not covered

- No live vendor or SaaS calls: identity, key vault and model endpoints are the
  offline wiremock/toxiproxy stand-ins. Real-IdP behavior (throttling shapes, TLS
  quirks, token clock skew) is untested.
- Azure `TokenCredential` secret references, mutual-TLS caller admission and the
  custom-plugin pipeline were not exercised in this slice's stack (their own milestone
  coverage; unchanged by this slice).
- net10.0 only: the libraries target net10.0 only (M5 gate, 2026-10-14) and CI runs
  10.0.x, so the numbers above cover the only framework this repo builds.
- Soak length is 2 h at steady load; no overnight duration run, no chaotic/soak
  mixture of drills under higher VUs, and the collector's journal capacity incident
  during drill setup (harness-side, resolved same session) means journal-backed
  claims are scoped to the windows actually captured.
- The README quick-start was not re-verified against this stack shape in this slice.

## 6. Slice 4b: drill verdicts against the declared text, three config-reload defects, and the release-path 404

This section records each slice-4b drill item (d1–d3, d5, d6) against its
**original pre-declared expectation** (the pre-declared text lives in each drill log),
the three configuration-reload defects the drills caught and their fixes, and the
release-path 404 that was d6's unexplained event. Every number cites a machine-local
drill log by base name — run dirs are ephemeral, the logs are the record. The unit
cells named below live in `tests/CredProx.Tests/YarpRouteTableCompletenessHoldTests.cs`.

**d1, d2, d3 — caller and operator elements MET.** The recovery element is
**NOT MET literally**: the observation is exactly one failure per route class while
the circuit breaker is open. That is the breaker doing its job — an open breaker
fails fast by design (transitions now visible: `45e8b4d`; attempt timeouts count
toward it: `5c02de9`). Recorded NOT MET against the declared zero-failure text,
with that mechanism, as expected breaker behavior.

**d5 — operator element NOT MET, accepted gap.** The dependency-free key-vault
polling provider fails silently by construction (`6888bcb` documents the silence);
no 4b fix changes it, and it is named here so the silence is never read as health.

**d6 — the three defects found, each with before and after evidence.**

1. *Config secrets lost after one bad save.* Before `8080e77`, minting read the
   live configuration: after a malformed save cleared the file's data,
   **9,379 of 14,229** requests failed `credential_unavailable` 502
   (`s4b-u5b-d6redrill-20261127.log`). After: the source owns a snapshot refreshed
   only on a fully-loaded configuration — the same drill shape shows minting
   continuing (`s4b-u17-d6rerun-20261127.log`). Unit RED/GREEN:
   `s4b-u7-red-20261127.log` → `s4b-u8b-focus2-20261127.log`.
2. *Registry gutted when another provider reloads.* Before `49124b7`, a healthy
   provider's reload rebuilt the secret sources from the cleared data and the
   running registry went out from under live traffic. After: while the
   configuration is incomplete the hold keeps the last good registries and
   secrets, logs one Error at inception and one Information at release, and
   rebinds cleanly — zero caller failures through the fault window, bar declared
   in the run header (`s4b-u17-d6rerun-20261127.log`). Unit RED/GREEN:
   `s4b-u9-red-20261127.log` → `s4b-u10-green-20261127.log` (106/106).
3. *YARP routes gutted.* Before `980f22a`, the root reload token fired against
   the cleared file data and YARP rebuilt its route table from it:
   **8,020 of 14,229** requests died as routing-layer 404s with no audit line
   (`s4b-u13-d6thirdlever-20261127.log`). After the route-table hold, the d6
   witness re-run shows the hold-inception line exactly once, zero audit
   anomalies, and a clean caller window (`s4b-u20-d6witness-20261127.log`).

**d6 recovery element NOT MET — measured, not guessed.** The witness re-run's
recovery window observed **1 routing-layer 404 in 14,229** requests
(`s4b-u20-d6witness-20261127.log`). That single event is the release-path 404
below; its true rate is about one event per two release episodes, so reading
1/14,229 as a rarity was a denominator artifact (one episode-class event divided
by a whole soak). No mechanism claim beyond what the release-path measurement
shows is made here.

### The release-path 404: measurement, defect, fix, re-measurement

An independent pure-YARP control run (240 reloads, 4,266,348 requests, zero
non-200) gave no support for a "pre-existing YARP race" reading, and a base-vs-tip
comparison cannot discriminate — the base has no hold, so it has no release. The
event was measured directly: **30 hold-and-release episodes** at `dcbe57a` under
the d6 cadence, non-200s counted in a fixed 120 s window per release, expectation
declared in the run header before launch, plus a control leg of 30 good route edits
(`s4b-u26-release404-20261127.log`). Release leg: **17 non-200s in 16 of 30
episodes** — 17/11,170 finished requests, per-episode hit p = 0.53 — with a
100 % uniform shape: GET 404s on one or both routes, +0.0 s to +26.2 s after the
episode's `Loading proxy data from config` line, zero audit lines (the class never
reaches the pipeline; audit denominators 284,384 and 284,397 with zero anomalies
on the two legs). Classification per the pre-declared threshold: a **slice 4b
release-path defect** — transient route absence during the hold-release table
swap — not a race inherited from YARP. Instrument limitation, disclosed: the
control leg's finished-request stream emitted nothing at all for the whole leg
(window denominators 0), so control == 0 rests on the audit streams and visible
failures; a fourth run to repair that asymmetry was skipped by ruling, the
pure-YARP control standing in its place.

**Fix (`e964539`).** Release is keyed on the inner provider's configuration
*object identity*: every inner configuration seen while held is remembered
(weakly) and is neither served nor released to — even after the hold clears —
until the inner provider hands out a configuration never part of the episode.
The root-token release path, which carried no information about which inner
configuration exists at dispatch time, was deleted. Three ordering cells prove
the shape: with root-first dispatch the defect reproduces exactly at baseline —
"a pull at the release fire saw 0 routes - the gutted snapshot reached YARP"
(`s4b-fix-red-20261127.log`) — and all three cells pass with the fix
(`s4b-fix-green-20261127.log`).

**Re-measurement (`e964539`).** Same instrument, same analyzer byte-for-byte,
release leg only, N = 30, bar declared in the run header before launch:
`RELEASE-SUM non200 = 0` across all 30 episodes.
The result is 30 of 30 episodes (`s4b-u27-releaseleg-20261128.log`): zero
non-200 among 10,453 finished-stream requests inside the release windows,
and zero anomalous non-200 among 284,399 audit `Request finished` lines
(95 % zero-hit bounds: at most 2.9e-04 per finished request, 1.1e-05 per
audit line). The planted canary was caught by the final scan and none fired
mid-run, so this zero is a zero read by a live detector. Two instrument
disclosures: the run's own BAR line printed NOT-PASSED because the sum
line's `episodes=` field counted window records (150), not episodes, so the
pre-written bar's grep could never match — the judgment above is from the
sum line's numbers and the 30 per-episode clear lines, and the field label
has since been corrected; and the control leg stayed skipped by ruling, as
above. The defect did not reproduce on the real path.
**Instrument note (0.17.1):** that headline counted releases written on a fixed
timer. The hold announcement is measured to land 23-53 s after the gut write, or
never in some episodes, so "30 of 30" reads correctly as zero non-200 among however
many releases provably ran while the table was held — the held denominator was
never recorded. The drill now ships gated: `tools/m33-soak/scripts/hold-release-drill.sh`
waits for the library's hold Error line (the completeness failure that engages the
hold, which fires with the fault) before each release and prints
`requested=`, `gated=` and `timeouts=` in its sum line; an episode whose hold never
appears is counted, not hidden. The route-table announcement itself needs a rebuild
after the incompleteness is observed and lands late or never in measured episodes,
so it proves recovery, not the hold — the gate does not depend on it.

The two NANO precisions from the slice-4 review were already folded in `478dadc`;
nothing further owed there.

### The fold record, corrected (slice 4c)

Slice 4c changes no library code. It corrects four provenance and wording
points on the fold record above, names the release-leg instrument defect
properly, and closes the survivors the review graded not-equivalent.

1. **Battery.** The fold's battery leg printed 2794 — it ran before the final
   tests-only commit. The tip battery at `0a93571` is **2798/2798** (net10.0),
   the merge's own trx. NANO where 2798 is cited: a `--list-tests` enumeration
   totals 2773 — parameterised theory rows enumerate once there and execute
   individually. This slice's battery leg at 4c tip: **2802/2802** (net10.0) —
   four cells above the tip battery, exactly the cells this slice adds — closed
   with the two scoped mutation legs recorded at the end of this section.
2. **Run provenance labels.** The fold's gates leg (`s4b-fold-gates`) and its
   u22 rerun (`s4b-fold-u22rerun`) are **content-identity runs at `e964539`** —
   headers `GATES-START ... HEAD e964539` and "fold content: e964539 + DIRTY 8"
   — and are quoted that way, never as tip claims. The u27 release leg above
   was likewise measured on committed `e964539` bytes; the transfer to tip is
   disclosed: the library source after `e964539` is keyed-descriptor handling
   and one log line, neither of which changes the graph the soak host builds,
   and the remaining fold commits are harness and tests only.
3. **The score convention, named once here.** Score means
   **(Killed + Timeout) / (Killed + Timeout + Survived)**, NoCoverage and
   CompileError separate unless a charge is named. The core leg is
   {Killed 308, Survived 38, NoCoverage 17, CompileError 70, Ignored 280}:
   **84.85** = 308/(308 + 38 + 17) **NoCoverage-charged** — the tool's own
   denominator; under the convention above, whole-surface **89.02** = 308/346,
   and three-target charged — the fold's three target files — **90.82** =
   267/294 (26+108+133 killed of 30+118+146 charged, 27 survivors). The ops
   leg is {Killed 39, Timeout 1, Survived 2, CompileError 6, Ignored 32}:
   **95.24** = (39+1)/42, NoCoverage absent, CompileError excluded. The core
   leg's population gate was scoped with a disclosed leak; run through the pinned
   two-sided gate, that fold report returns `POPULATION-FAIL` at rc=1 and the gate
   output names the leaked files — `Secrets/ConfigurationCompleteness.cs tested=41`
   and `Secrets/ConfigurationSecretSource.cs tested=11` — a failed gate, not merely
   a disclosed one.
4. **The survivors are five files, not three.** The core leg's 38 survivors:
   `Startup/CredProxStartupValidator.cs` 13, `CredProxReverseProxyBuilderExtensions.cs`
   10, `Secrets/ConfigurationCompleteness.cs` 10,
   `CompletenessHeldProxyConfigProvider.cs` 4,
   `Secrets/ConfigurationSecretSource.cs` 1. Eleven of the 38 are in the two
   carried `Secrets` files and were graded in the earlier baseline
   (`dcbe57a`'s run held one further `ConfigurationCompleteness` survivor the
   fold itself killed). The ops survivors are exactly two:
   `ClusterResilienceRegistry.cs` `:99` (String) and `:152` (Boolean).
   NoCoverage distribution: builder 10, hold 1, validator 1, Secrets 5. Full
   survivor keys (file + line + mutator + replacement) are in the slice
   evidence folder.

**The F-2 instrument defect, named.** The u27 BAR mislabel is a counter defect,
not only a label defect: the summing grep also matched the four
`RESULT-LOADING` lines per episode, so the counter read 150 = 30 + 120 while the
numeric fields were unaffected. The corrected instrument (`s4c-f2-releaseleg.sh`,
for reuse in later slices) sums RESULT lines only, takes the episode count from
the *declared* clause rather than a derived count, and checks `denom > 0` in
the pre-flight — the hole that let u26's control leg read as 0. The pre-flight is
mode-aware: in verify mode a zero denominator prints
`F2-PREFLIGHT-WARN preflight denom=0 (historical disclosed blind spot; LIVE mode
aborts here)` and the run continues — only live mode aborts — so a verify-mode
PASS records the gate as armed, not fired, while a live PASS cannot carry a
zero-denominator episode at all. It is proven by
dry run against the genuine u27 log and three doctored copies
(`s4c-f2-dryrun.log`): the genuine log prints PASS with `episodes=30`; removing
one episode's RESULT line prints INVALID; inserting a sixth LOADING line in an
episode prints INVALID from the structure check while the episode count stays
30; and replacing one episode's finished-request denominator with 0 prints
INVALID.

**The F-5 kill set, proven red-then-green.** Every new or upgraded cell is red
against the exact fold mutant line and green at tip (135/135 across the five
touched classes). Killed: hold `:138`'s `&&` widening; builder `:72`, `:162`,
`:181` (String) and the `:356` `continue;` removal; validator `:168`, `:233`
(String) and the `:296`/`:299`/`:302` `?? []` removals; ops `:99` (String).
The hold's two record-only lines `:107`/`:109` are graded
**by-design-unverified**, replacing any silent accept: the deletion is
observable only if a recorded gutted configuration object is handed out again
after the hold heals, and no contract-legal provider does that; the floor cell
`PullDuringStartupHold_RecordsTheUnseenConfig_ReleaseContractStillHolds` pins
the recording behaviour anyway. The surviving set after the scoped legs — 16
core mutants in the three target files, the 11 carried `Secrets` survivors and
the single ops survivor — keeps its fold grading (measured below; an earlier
draft of this paragraph carried a miscounted 25). Disclosure: four of these mutants (`:296`, `:299`, `:302`,
`:138`) compile only with warnings-as-errors relaxed — the repository's tip
settings reject them as CS8604/CS8602 — and the red runs compiled them that way,
the same looseness under which the fold graded them non-CompileError.

**The scoped gates at 4c tip.** The slice closed with two scoped mutation legs
over the four touched files — core, then operations — each carrying file-level
mutate lists, with the pinned population gate run first on every landed report:
both legs `POPULATION-OK` at rc=0, the target population unchanged at 294 core
and 42 ops. All ten named target mutants are killed. One further fold survivor
died unasked: validator `:222`'s null-coalescing left-removal (replacement
`p.GetType().Name`) is killed by the merged-warning cell, whose full-message pin
also pins the unwrapped provider name inside it — recorded as kill-set drift
with the population fixed, not silently absorbed. The three-target charged score
moves **90.82 → 94.56** (278/294: 16 survivors, 12 NoCoverage, CompileError
excluded as above). The ops leg kills `:99` (String) and reads **97.62** =
(40+1)/42 with `:152` (Boolean) its only survivor. The `?? []` and `&&` mutants
grade Killed in these legs, under the same build relaxation disclosed above.

# Benchmarks and regression tracking

CredProx sits in the path of every vendor call, so its cost per request is part of the
product. This page explains how that cost is measured, what the committed baselines
mean, and how `scripts/bench-compare.sh` turns a new run into a pass or fail result. The
last section records the allocation changes of past releases.

## Suites

All suites live in `tests/CredProx.Benchmarks` (BenchmarkDotNet).

| Suite | What it measures |
|---|---|
| `OverheadBenchmarks` | The headline: the same loopback HTTP request through **plain YARP** versus through **CredProx**, against one in-process stub upstream on real Kestrel loopback sockets. Arms: plain baseline, static-key header attach, OAuth client-credentials on a warm token cache, the same plus response scrubbing (the production default), and SSE time-to-first-event plain versus CredProx. The plain arm is the benchmark baseline, so the report's ratios are the per-request overhead **within the same run**. |
| `MeteringOverheadBenchmarks` | The cost of usage metering: plain YARP, CredProx with the operations package but no metering, metering on, and metering with usage parsing. |
| `TokenCacheBenchmarks` | The token-cache hit path (nanoseconds, zero allocation) versus a single-flight cache miss. |
| `DestinationBenchmarks` | Destination registry lookup and address-template expansion. |
| `AuditRedactorBenchmarks` | Redaction of a sensitive value from a log message. |
| `PresetBenchmarks` | Host composition cost with and without preset registration. |

## Running

```bash
dotnet run -c Release --project tests/CredProx.Benchmarks -- --filter "*"
```

Results go to `BenchmarkDotNet.Artifacts/results/` under the directory you run from:
a GitHub-markdown report and a full JSON file per suite. The job settings (1 launch,
5 warm-up, 15 × 250 ms iterations) are fixed in `Program.cs`, so the baselines and every
comparison run use the same settings. A full pass takes about 3 to 5 minutes. Run it
only on a quiet machine (load average well below the core count, no other builds
running); numbers taken on a busy machine are not usable.

## Reading the results

Absolute times on a shared machine vary widely: the per-request HTTP means move by tens
of percent between runs because of scheduling and CPU frequency. Two numbers are
reliable:

- **Allocated bytes per operation** — deterministic, quoted in every report.
- **Same-run ratio** — each arm divided by the suite's baseline arm within one run.

Percentiles (P95 included) are per case in the JSON's `Statistics.Percentiles`.

On a shared machine the overhead suite is in practice an **allocation gate**. Its ratio
resolution is about 16 µs (×1.15 of the plain-YARP mean), so the micro suites catch
latency regressions, and a same-run ratio below 1.0 is noise, not an improvement.

## Measured noise (basis for the gates)

Drift measured by rerunning unchanged code on a shared development machine:

| Signal | Observed drift across unchanged reruns |
|---|---|
| Overhead suite, same-run ratio (echo arms) | ×1.6 – ×2.8 |
| Overhead suite, same-run ratio (SSE arms) | ×1.6 – ×1.8 |
| Overhead suite, absolute mean | up to ±45% |
| Overhead suite, allocations (echo arms) | ≤ 7 B (≤0.1%) |
| Overhead suite, allocations (SSE arms, 3-event bounded stream) | Not deterministic. `SseCredProx` readings at unchanged code have ranged from about 11,700 B to 21,100 B, and the released code has crossed a +12% line as often as a candidate. A fixed 12% fail line therefore cannot gate these arms; see the gate rules below. |
| Micro suites, same-run ratio | ≤ ×1.13 (worst: the sub-microsecond destination arms — nanosecond-scale measurements against nanosecond-scale denominators) |
| Micro suites, absolute mean | ≤ +2.1% (except arms below ~100 ns, which track the ratio) |
| Micro suites, allocations | ≤ 16 B — **except** `TokenCacheBenchmarks.SingleFlight`: band 23,444 – 23,520 B (≈76 B) at unchanged `src/` |

The SSE arms abandon a live stream mid-read, so the number of buffered socket
events per operation varies slightly with timing — their allocations are not fully
deterministic. `SingleFlight` runs 64 concurrent waiters on a cold key, so each
operation also pays for BCL continuation objects whose count depends on
inline-vs-scheduled completion: reruns at unchanged code measured 23,444 to 23,520 B. Everything else on the list is
deterministic.

## The gate: `scripts/bench-compare.sh`

```bash
scripts/bench-compare.sh tests/CredProx.Benchmarks/baselines/0.21.0 \
    BenchmarkDotNet.Artifacts/results
```

Exits non-zero on a regression. Per method:

| Check | Overhead suite | Micro suites |
|---|---|---|
| Allocated bytes/op | FAIL above +32 B (SSE arms: above +12% **WARN**, hard FAIL above 2.5× the baseline allocation) | FAIL above +32 B (`SingleFlight`: max(32 B, 1% of baseline)) |
| Same-run ratio rise | WARN above ×1.15 (noise reaches ×2.8 — a fail-gate there would be theatre) | WARN above ×1.15, **FAIL** above ×1.25 (worst observed unchanged drift ×1.13 — the warn threshold sits above it) |
| Absolute mean rise | WARN above ×1.15 | WARN above ×1.15 |
| New-run `Statistics.N` below `N_FLOOR` (10) | WARN | WARN |

The allocation allowance is per-arm. An arm gets a proportional allowance only on
MEASURED scheduling noise with evidence in "Measured noise" above — never to make a
release pass. The key is the exact `(suite, method)` pair in `NOISY_ALLOC_FRACTION`
(never a substring or whole-suite match) and the fraction multiplies the BASELINE
allocation. Every other arm keeps the flat 32 B: the flat epsilon is the default,
never the proportional one. The applied allowance is printed on every gated arm as
`[allow ...]`.

The two SSE arms are warn-only above their allowance and hard-FAIL above 2.5× the
baseline allocation (`GROSS_ALLOC_FAIL_MULT`, keyed by the same exact
`(suite, method)` pair). Interleaved runs of released and candidate code crossed the
+12% line equally often: scheduling noise alone reaches 1.26×, and a candidate with
none of its changes in the arm's path reached 1.95×. A fail at 12% therefore cannot
identify a code change. A gross regression (buffering the stream end to end,
a scrub blow-up) lands above 2.5× and still FAILs. Every other arm is unchanged:
the flat 32 B stays a hard FAIL and so does `SingleFlight`'s max(32 B, 1%).

The comparison key is `(suite class, method, Parameters)`: `[Params]`/`[Arguments]`
rows stay distinct arms instead of silently collapsing into one, and the suite
baseline-arm check runs once per parameter set present in either tree. A report row
duplicated in title AND parameters makes the key ambiguous (JSON order would decide
which row wins) — the gate FAILs on it and never partial-downgrades it.

Every `ok` line prints the arm's N and P95 (`µs`, `n/a` when BDN wrote no
percentiles) so a quiet pass still shows what the verdict rested on; an arm whose
new-run `Statistics.N` is below `N_FLOOR` (default 10) WARNs — a thin sample cannot
support the statistics the gate reads. The floor gates the new run only: the
committed baseline passed review once. A `RATIO-SKIPPED` arm — its same-run ratio
uncomputable because the suite's baseline arm is missing or unusable (which itself
FAILs below) — also counts: FAIL in fail-mode suites, WARN in warn-mode ones, so the
summary line can never read clean while a timing gate sat out.

Overrides: `EPS_ALLOC`, `EPS_ALLOC_PCT` (explicit: re-fractions every proportional
arm; the value is a FRACTION of the baseline — `0.08` allows 8%, `1` allows 100%;
unset: the per-arm fractions above; never touches flat arms), `RATIO_WARN`, `RATIO_FAIL`, `MEAN_WARN`,
`N_FLOOR` (statistics-count warn floor, default 10), `ALLOW_PARTIAL=1` (accept a
partial run, loudly), and `TIMING_MODE=fail|warn` to
force one mode for all suites — for example on a dedicated benchmarking machine,
where tightening the overhead timing gate becomes reasonable (see "A quieter
machine" below). The script refuses to start (exit 2) when `RATIO_WARN` ≥
`RATIO_FAIL`: inverted thresholds would put the warn above the fail, making the
timing FAIL unreachable.

A method or suite present in the baseline but absent from the new run **FAILS** —
a lost or renamed arm is a regression, not a gap in the report. To gate a single
suite, either point both arguments at directories holding the same single suite's
baseline JSON (the gate then covers exactly that suite), or run against the full
baseline with `ALLOW_PARTIAL=1`, which downgrades the missing suites and methods to
loud warnings for a deliberate partial pass. A suite's baseline arm missing on
either side always FAILs: without its denominator the suite cannot gate timing.
With `ALLOW_PARTIAL=1`, a run that compares ZERO methods FAILs — partial still has
to mean some coverage; an empty results directory is not a partial pass. A no-statistics
arm fails the same way: the SSE framing/redaction assertion throws inside the benchmark,
which makes that BenchmarkDotNet arm NA while `dotnet run` itself still exits 0 —
`bench-compare` catches it because an arm without statistics FAILs even with
`ALLOW_PARTIAL=1`.

Known blind spots: the same-run ratio is blind to a slowdown of the *baseline* arm
itself (plain YARP getting slower makes CredProx look better) — the absolute-mean
WARN catches most of that, and allocation checks are unaffected. And single-arm
suites (`AuditRedactorBenchmarks`) have no ratio gate at all: their only method is
their own baseline arm, so the ratio is 1.000→1.000 by construction and only the
allocation check and the never-failing absolute-mean WARN guard them.

The gate has been checked against deliberate regressions: an extra 8 KB allocation
per request on a hot arm and a 1 ms delay in a hot micro method both fail it.

## Refreshing the baseline at each release

1. Run a full pass on a quiet machine against the release commit (see above).
2. Copy the `*-report-full.json` and `*-report-github.md` files into
   `tests/CredProx.Benchmarks/baselines/<new-version>/`.
3. Update `MACHINE.md` there with date, CPU/OS/.NET/job and the load averages
   before and after the pass.
4. Compare the previous release's baseline against the new run before overwriting
   history, so a regression is never baked into the new reference.

Each release's baseline lives in `tests/CredProx.Benchmarks/baselines/<version>/`.

## A quieter machine (recommendation)

These numbers come from a general-purpose machine under ordinary load. For tighter
timing gates: a machine pinned to its performance CPU governor (or with
frequency scaling disabled), no desktop or container workloads during the pass, and
ideally isolated cores. On such a machine rerun the noise check (two unchanged
passes) and, if the ratio drift drops under ~3%, consider `TIMING_MODE=fail` for
all suites and a nightly schedule.

## Allocation history

Changes in per-request allocation at past releases, newest first. Each release's exact
figures are in its baseline directory.

### 0.20.0

Single-iteration allocation figures vary by up to about 80 B per operation on the
loopback arms on a loaded host, so the 0.20.0 gate was decided with a longer probe
(10,000 operations, 5 times). Every CredProx arm measured at or below the 0.19.0
baseline. Caller-key routes allocate 40 B less per request than in 0.19.0.

### 0.19.0: a caller-budget allocation, found and removed

The 0.19.0 gate (against the 0.18.1 baseline) failed three arms by a few dozen bytes:

| Arm | 0.18.1 baseline | 0.19.0 candidate | Delta |
| --- | ---: | ---: | ---: |
| `Metered` | 11,434 B | 11,485 B | +51 B |
| `MeteredUsage` | 20,785 B | 20,829 B | +44 B |
| `PlainYarp` | 5,690 B | 5,737 B | +47 B |

The 0.19.0 release notes called these variance, because `PlainYarp` (no CredProx code)
moved by a similar amount. That was wrong for the two metering arms: later runs put
them at +41 B and +42 B with `PlainYarp` unchanged. The cause was a closure in the
caller-budget stage (`CallerBudgetFeature.ApplyAsync`), 40 B on x64, allocated on every
request even for callers without limits. The callback now lives in its own method, so
the closure is built only when a window is held. A unit test measures the stage's
allocation (0 B for a caller without limits) and fails if it returns.

### 0.13.1: escaped-echo redaction

The 0.13.1 security patch made the scrubber catch JSON-escaped echoes of a secret. It
adds a constant 27 to 35 B per request to `OAuthCacheHitScrub`. No other overhead arm
moved. This cost was accepted as the price of the fix.

### 0.12.0: the package split

The 0.12.0 gate (against the 0.11.0 baseline) failed the three credential-attach arms:

| Arm | 0.11.0 baseline | 0.12.0 candidate | Delta |
| --- | ---: | ---: | ---: |
| `OAuthCacheHit` | 7,864 B | 7,976 B | +112 B |
| `OAuthCacheHitScrub` | 9,735 B | 9,843 B | +108 B |
| `StaticKeyAttach` | 7,457 B | 7,575 B | +118 B |

The roughly 1.5% increase was accepted for 0.12.0 as the cost of the smaller core. It
was later traced to a delegate built on every request for the measured-body hand-off,
whether or not anything measured a body. That hand-off is now a flag on the request
state, so nothing is built per request, and a test fails if a delegate-typed field
returns to the request state. `StaticKeyAttach` also varied by up to 17 B between runs;
the cause was not found.

### 0.9.2: pooled scrubbing buffers

The scrubber's buffers are rented from an `ArrayPool<byte>` and returned cleared:

- The OAuth cache-hit scrub arm dropped from 42,650 B to 9,729 B per request: from 7.5×
  to 1.7× the plain-YARP arm. Against the OAuth cache-hit arm without scrubbing, the
  scrubbed cost is 1.24×; the difference is the cache machinery, not the scrubber.
- SSE through CredProx dropped from 116,243 B to between 81,129 and 88,747 B per
  connection, a 24% to 30% reduction. The SSE payload carries no secret, so this arm
  measures the per-event machinery, not redaction itself.
- Two changes were measured and not made: rewriting the response-header sweep to use
  enumerators only (a net +124 B per request), and the synchronous `Read` path (the
  async YARP path never reaches it).
- The remaining SSE overhead over plain SSE (about +12 to 22 KB, depending on the run)
  sits in the response-scrubbing pipeline around the stream hand-off. It is the cost of
  the current design, not a regression.

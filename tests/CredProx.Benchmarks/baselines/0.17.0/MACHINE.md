# Baseline run environment — 0.17.0

- Source: measured detached at the release commit
  `abdbc58438e6db8c2ad7fe3095a9d9f4f6c2d3d4`, porcelain clean — the released 0.17.0
  bytes. The library sources are byte-identical from `1e0e06b` through this commit
  (the release and publish-record commits move version pins, docs and the release
  history only; the checker measured the identical src tree hash between them).
- Date: 2026-12-03, 04:19:45 → 04:22:31 UTC (leg window including build and
  restore). 17 benchmarks across 6 suites (Overhead 6, MeteringOverhead 4,
  Destination 2, TokenCache 2, Preset 2, AuditRedactor 1).
- OS: Linux, kernel 7.0.0-44-generic (Ubuntu 26.04.1 LTS), x86_64.
- CPU: Intel Core i9-10900KF @ 3.70 GHz, 10 physical / 20 logical cores.
- .NET SDK 10.0.115, .NET 10.0.15; BenchmarkDotNet 0.15.8.
- Job (pinned in `Program.cs`): LaunchCount 1, WarmupCount 5, IterationCount 15,
  IterationTime 250 ms.
- Load averages: 2.48 2.22 2.58 at pass start, 4.18 3.19 2.90 at pass end. The
  machine is shared with desktop, container and local-model workloads; the
  same-run ratio gates in `scripts/bench-compare.sh` carry the comparison, and
  timing arms stay warn-only (see `docs/benchmarks.md`).
- Bake guard vs the `0.16.0` baseline (run before this baseline stood, per the
  refresh steps in `docs/benchmarks.md`): `bench-compare: 17 methods compared,
  FAIL=0 WARN=4`, exit 0. All four warnings are warn-mode timing drift
  (`MeteredUsage` x1.42, `PlainYarp` x1.53, `OAuthCacheHit` x1.60 on its
  live-HTTP ratio arm, `OAuthCacheHitScrub` x1.21). Every allocation arm sits
  flat or better: at most +28 B inside the +32 B flat allowances, `SseCredProx`
  +1024 B inside its 12 percent warn band, `SingleFlight` −271 B.
- Self check (the refresh's own bite): the same run compared against this folder
  reads `bench-compare: 17 methods compared, FAIL=0 WARN=0`, exit 0 — the folder
  is complete for every method the gate compares.

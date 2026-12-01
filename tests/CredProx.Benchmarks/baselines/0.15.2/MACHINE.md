# Baseline run environment — 0.15.2

- Source: measured detached at the release commit `d614ea48af0f4885aa6a8f5af523ae722efac85f`,
  porcelain clean — the release-gate pass of the `0.15.2` prep. The published packages were
  built from the public squashed commit `78235cdad78439cce1e90dcda8211d80cf408ed8`, whose tree
  is identical to `d614ea4` (`78235cd^{tree}` = `d614ea4^{tree}`), so this run measures the
  published `0.15.2` library bytes.
- Date: 2026-11-25, about 18:08 → 18:11 UTC. BenchmarkDotNet's global total time was
  2 min 26 s; 17 benchmarks executed across 6 suites (Overhead 6, MeteringOverhead 4,
  Destination 2, TokenCache 2, Preset 2, AuditRedactor 1). `MeteringOverheadBenchmarks` is
  new in this baseline (the M50 metering surface); the 0.15.0 baseline has no file for it.
- OS: Linux, kernel 7.0.0-42-generic (Ubuntu 26.04.1 LTS), x86_64.
- CPU: Intel Core i9-10900KF @ 3.70 GHz, 10 physical / 20 logical cores.
- .NET SDK 10.0.115, .NET 10.0.15; BenchmarkDotNet 0.15.8.
- Job (pinned in `Program.cs`): LaunchCount 1, WarmupCount 5, IterationCount 15,
  IterationTime 250 ms.
- Load average: **not recorded** for this pass. The machine is shared with desktop,
  container and local-model workloads; the same-run ratio gates in `scripts/bench-compare.sh`
  carry the comparison, and timing arms stay warn-only (see `docs/benchmarks.md`).
- Release gate vs the `0.15.0` baseline (there is no `0.15.1` folder; the `0.15.1` release
  also gated on `0.15.0`): `bench-compare: 13 methods compared, FAIL=0 WARN=3`, exit 0.
  - `SseCredProx` alloc 11,977 → 17,888 B, a warn-only arm (above 2.5× is the only stop).
    The `0.15.1` gate read 16,812 / 16,206 B against the same base, and the `0.15.2` delta
    does not touch the SSE path.
  - `OAuthCacheHitScrub` ratio 1.127 → 1.499, mean ×1.85, timing only.
  - `PlainYarp` mean ×1.39, timing only.
  The release accepted all three as machine drift. They are baked into this baseline knowingly:
  every flat-gated allocation arm (all but the two warn-only SSE arms) moved by at most 1 B.
  `SsePlain` read 7,230 → 7,428 B, inside its own allowance.

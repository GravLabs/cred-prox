# Baseline run environment — 0.16.0

- Source: measured detached at the release commit
  `533543f51f7756f51a675338b6e0cf837d083e56`, porcelain clean — the released 0.16.0
  bytes. A second full pass at the reopened dev commit `9d55ddd` compares against this
  baseline as the reopen gate; the library sources are identical between the two
  revisions (`git diff 533543f 590345d -- src` is empty, and the reopen commits move
  version pins, docs and tooling only), so both passes measure the same library code.
- Date: 2026-12-01, about 20:27 → 20:30 UTC. BenchmarkDotNet's global total time was
  2 min 31 s; 17 benchmarks across 6 suites (Overhead 6, MeteringOverhead 4,
  Destination 2, TokenCache 2, Preset 2, AuditRedactor 1).
- OS: Linux, kernel 7.0.0-44-generic (Ubuntu 26.04.1 LTS), x86_64.
- CPU: Intel Core i9-10900KF @ 3.70 GHz, 10 physical / 20 logical cores.
- .NET SDK 10.0.115, .NET 10.0.15; BenchmarkDotNet 0.15.8.
- Job (pinned in `Program.cs`): LaunchCount 1, WarmupCount 5, IterationCount 15,
  IterationTime 250 ms.
- Load averages: 6.87 4.91 3.54 at pass start, 3.78 4.53 3.63 at pass end. The machine
  is shared with desktop, container and local-model workloads; the same-run ratio gates
  in `scripts/bench-compare.sh` carry the comparison, and timing arms stay warn-only
  (see `docs/benchmarks.md`).
- Release gate vs the `0.15.2` baseline (run before this baseline stood, per the
  refresh steps in `docs/benchmarks.md`): `bench-compare: 17 methods compared,
  FAIL=0 WARN=2`, exit 0.
  - `Metered` ratio 1.546 → 2.094, mean ×1.27, timing only (the metering arms are
    warn-only).
  - `SsePlain` alloc 7,428 → 9,532 B — a warn-only SSE arm, inside its 2.5× stop.
  Every flat-gated allocation arm moved by at most 1 B.
- Reopen gate vs this baseline (second full pass at the reopened dev commit): the
  first pass read `OpsNoMetering` at 11,154 B (+65 B over this baseline's 11,089 B,
  FAIL=1) while the machine was still busy; an immediate re-run on a quiet machine
  (load 3.54 at start, no other builders) read 11,088 B, and the accepted compare is
  `bench-compare: 17 methods compared, FAIL=0 WARN=4`, exit 0. The four warnings are
  live-HTTP timing drift (means ×1.2–×1.7) with allocations inside ±12 B.

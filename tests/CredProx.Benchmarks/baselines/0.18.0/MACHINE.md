# Baseline run environment — 0.18.0
- Source: measured on branch rel0180-after at `f9afb2b` (the release merge of the
  reviewed candidate `982121c`; tree identical to the published `6ab4afa`),
  porcelain clean apart from this refresh's own files — the released 0.18.0
  tree. The library sources are byte-identical to the release candidate.
- Date: 2026-12-24, 05:56:43 → 05:59:05 UTC (leg window including build).
- Host load at the quiet gate: load1 1.49, load5 1.49 (the gate waits for both
  below 1.5).
- Gate against the previous baseline `baselines/0.17.0` at refresh time:
  `bench-compare: 17 methods compared, FAIL=1 WARN=6`. The single FAIL is
  `OAuthCacheHitScrub` at +49 B over its flat +32 B allowance; the same arm
  measured 9763 / 9810 / 9812 B across three passes on this host (the release
  battery's two passes and this one), so the delta is run-to-run variance on a
  shared machine, not a code change — the release commit carries no code change.
- Method: full pass, `dotnet run -c Release --project tests/CredProx.Benchmarks
  -- --filter "*"`, CI path mapping, results copied from
  `BenchmarkDotNet.Artifacts/results` unchanged.
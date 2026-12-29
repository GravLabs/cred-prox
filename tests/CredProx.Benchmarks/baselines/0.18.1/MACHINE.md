# Baseline run environment — 0.18.1
- Source: measured on branch rel0181-after at `4aa384f` (the release merge of the
  reviewed candidate `457c398`; tree identical to the published `2d73f2e`),
  porcelain clean apart from this refresh's own files — the released 0.18.1
  tree with the dev line reopened at 0.18.2-dev. The library sources are
  byte-identical to the release candidate.
- Date: 2026-12-28, 07:04:30 → 07:06:57 UTC (leg window including build).
- Host load at the quiet gate: load1 1.48, load5 1.24 (the gate waits for both
  below 1.5).
- Gate against `baselines/0.18.0` at refresh time: `bench-compare: 17 methods
  compared, FAIL=0 WARN=4` (OpsNoMetering, OAuthCacheHitScrub, SseCredProx and
  SsePlain over their flat or percentage allowances in warn-mode; no method
  over its fail allowance).
- Invocation: `dotnet run -c Release --project tests/CredProx.Benchmarks --
  --filter "*"` from the repo root; the results witness is the six
  `report-full.json` files copied into this folder.
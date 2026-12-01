# CredProx internal security pass — everything since M47

**INTERNAL.** This is an internal review pass, not an external or third-party audit and not
a security certification; the owner ruled it stays labelled internal. It is one seat's
adversarial reading of the code at a pinned revision, with attack cells, and it says what it
did not cover.

## Scope

`git diff 8e41565..90be031 -- src` — 125 files, +3764/-728. In plan terms: **M47** deferred
hardening (including the fail-closed uninspectable-response mode), **M48** the API freeze
(types internalised and changed), **M49** ten packages into six behind one entry point (DI and
configuration wiring), **M50** usage metering and the four usage readers, **M55**
`ScopeInAssertion`, and the **M53** agent sample. `90be031` is `main` at the time of writing.

## Method

Read at source at the pinned revision, then proved with executable evidence rather than
argument: the attack cells in `tests/CredProx.Tests/CredProxSecPassMeteringUsageTests.cs`
(11 cells, all green — they pin the observed behaviour the findings describe) plus two
wall-clock measurements of the parse path, run through both the reader API and the shipped
`UsagePeekStream` wrapper. Severity HIGH / MEDIUM / LOW / INFO, each with a `file:line`.
No live calls, no vendor traffic, no credentials involved. Breadth surveys of the wiring diff
and the public-surface/sample diff were run as read-only subagents and every claim repeated
here was re-read at the cited line by the reviewing seat. Where an item turned out to be
already documented or already refused, that is said instead of inflated.

Environment of the evidence: net10.0, Release, one machine, nothing else running. The
solution built clean at `90be031` (0 warnings, 0 errors, `CredProx.slnx`, samples included) and
the offline `CredProx.Tests` battery with these cells added is **2657/2657** (2646 at `90be031`
plus the 11 cells here). The coverage gate was not re-run here: this commit adds tests and one
document and no `src` line, and `src` is byte-identical from `4b8746f` (slice 1d, whose merge
record carries the Release gate at 98.47 line / 94.97 branch) to `90be031`, so that result is
the current one.

## Findings

| # | Severity | One line |
|---|---|---|
| F-1 | MEDIUM | A usage report from the upstream is trusted with no plausibility bound: one hostile response can push a caller's token counters to ~9.2e18. |
| F-2 | MEDIUM | Both non-streaming readers re-walk the whole held body on every chunk, and the *upstream* picks the chunk size, so a drip-feeding vendor converts the parse window into a CPU bill. |
| F-3 | LOW | A reader that throws costs that response its token count with no diagnostic of any kind; "no usage" and "metering broke" are indistinguishable to the operator. |
| F-4 | LOW | A caller-token configuration that arrives empty silently drops caller-token admission; the pre-merge entry point used to refuse it and the core has no configured-section gate for that section. |
| F-5 | LOW | The agent sample teaches copy-me hygiene misses: a secret slot committed with a literal value, the client secret and the minted token passed on the command line, and minted key material landing in an unignored path. |
| F-6 | INFO | `RefreshOn401Options.MaxRetriedBodyBytes` default rose 16x (64 KiB to 1 MiB) — deliberate, parity-motivated and CHANGELOG-documented, but it is a public-default capacity change on the credential-replay path. |
| F-7 | INFO | A host that registers `CredProxAuth.CallerPolicy` first now keeps its own (weaker) definition; documented host-first, and pipeline enforcement does not depend on it. |

### F-1 — an upstream decides the number that gets billed (MEDIUM)

`src/CredProx.Operations/Metering/OpenAiJsonUsageReader.cs:98-111`,
`src/CredProx.Operations/Metering/AnthropicJsonUsageReader.cs:96-109`,
`src/CredProx.Operations/Metering/OpenAiSseUsageReader.cs:333-345`,
`src/CredProx.Operations/Metering/AnthropicSseUsageReader.cs:352-364` accept any positive
value inside the `long` range and `CredProxMeteringResponseFeature.cs:179-187` adds it
straight to `credprox.usage.input_tokens` / `credprox.usage.output_tokens`
(`MeteringDiagnostics.cs:46-55`). There is no plausibility bound and no configured ceiling.

Proved green by `ExtremeReportFromUpstream_IsAcceptedVerbatim` (all four readers accept
`9223372036854775807` as input *and* output) and
`ImplausibleButOrdinaryLooking_Report_IsAcceptedVerbatim` (1e15 input tokens is not flagged).
The exposure per response is bounded to one report —
`RepeatedUpstreamReports_LastPositiveWins_NeverSummed` and
`JsonReader_StopsAtTheFirstClosedUsageObject_SecondReportIsNotCounted` pin that reports never
accumulate — and the existing guards are right for what they claim: non-positive values are
not reports (no counter moves backwards) and an out-of-range number is declined rather than
clamped. The gap is that nothing distinguishes a real 800-token report from a 9e18 one, on a
meter whose stated purpose is billing (`docs/operations/metrics.md`). Not a leak and not an
auth issue: a billing-integrity and downstream-overflow exposure (a single sample at
`long.MaxValue` overflows any consumer that sums in `long`), reachable by a compromised or
hostile upstream on a route that opted into usage counting.

Suggested treatment (routed, not applied): a configured ceiling alongside
`CredProxMeteringOptions.MaxUsageParseBytes` (for example a per-response reported-token cap),
plus a counter or warning when a report exceeds it so an inflated provider is visible.

### F-2 — chunk-count-driven parse cost (MEDIUM)

`OpenAiJsonUsageReader.cs:55-73` copies each chunk into a growing buffer and rebuilds
`Utf8JsonReader` over `_buffer[0.._length]` — from offset zero — and `:143-155` keeps every
byte when the pass ends on an incomplete token, so the next chunk re-walks the whole
accumulation. `AnthropicJsonUsageReader.cs:53-70` is the same shape. Cost is therefore
`window^2 / (2 x chunkSize)`, and **the chunk boundaries are chosen by the upstream**, not by
the operator: the vendor owns the socket writes and can dribble bytes.

Measured on this machine (net10.0 Release, unterminated-string body, one `Observe` per chunk):

| fed body | 4096-byte chunks | 1024 | 256 | 128 |
|---|---|---|---|---|
| 1 MiB (the default window) | 6-7 ms | 22-23 ms | 87-93 ms | 170-174 ms |
| 4 MiB | — | 326-366 ms (1 MiB: 40-41 ms) | — | — |

Through the shipped path (`UsagePeekStream` over a stream that hands out 128 bytes per read,
`maxParseBytes` = the 1 MiB default): 174-176 ms of thread-blocking CPU per response, with
all 1048576 bytes forwarded byte-identical. Scaling is quadratic in the window (4x bytes at a
fixed chunk size cost about 16x time), so the documented maximum window
(`CredProxMeteringOptionsValidator.cs:20-23` allows 64 MiB) puts the same drip at roughly
**12 minutes of CPU for one response** — an extrapolation from the two measured points, stated
as such.

`docs/operations/metrics.md:73-77` already names the re-walk and its super-linear cost, but it
frames it as the price of the operator raising the window and quotes 19 ms for a full 1 MiB
window. What the note misses is the adversarial term: the operator does not control the
multiplier, and the same note invites operators to raise the window when a provider reports
usage late — which squares the exposure. The streaming pair is not affected:
`OpenAiSseUsageReader.cs:110-114` resumes the scan instead of re-walking, and both SSE readers
hold a fixed 64 KiB frame (`OpenAiSseUsageReader.cs:23`, `AnthropicSseUsageReader.cs:19`).

Proved green by `JsonReader_ParseCostTracksChunkCount_NotBodyBytes` (the same 256 KiB body,
128-byte chunks against 4096-byte chunks: the cost tracks the chunk count, which a
single-pass parser would not).

Suggested treatment (routed, not applied): resume the reader instead of re-walking (keep the
`Utf8JsonReader` state, or compact consumed bytes out of the front of the buffer), or bound
parse work per response in bytes-scanned rather than bytes-held. Filing as MEDIUM, not HIGH:
it needs metering opted in on the route plus a hostile or compromised upstream, and it is
bounded per response — but it is thread-blocking work inside the response copy path, so a
handful of concurrent drip responses degrades the whole host.

### F-3 — silent metering loss (LOW)

`UsagePeekStream.cs:113-117` (and `:174-188` at completion) catch every reader exception,
stop feeding and record nothing — with no logger on the path at all. Proved green by
`ReaderThatThrows_LosesTheWholeResponsesUsage_BytesUntouched`: one throwing chunk, caller
bytes byte-identical, counters null forever. The fail-open direction is correct for the
caller's bytes (a metering fault must never change the response, and it does not), so the
finding is observability only: the operator sees zero usage and cannot tell "the provider
reported nothing" from "the reader threw". A counter or a once-per-process warning on the
reader-exception arm closes it.

### F-4 — a caller-token section that arrives empty is silently absent (LOW)

`src/CredProx.Identity/DependencyInjection/CredProxIdentityBuilderExtensions.cs:44-47`
registers caller-token machinery only when `CredProx:CallerToken` has children. If a config
source comes back empty for that section, nothing registers and nothing refuses: the
required-value refusals (`CallerTokens/DependencyInjection/CredProxCallerTokenServiceCollectionExtensions.cs:101-124`)
never run, because the leg never runs. Before the merge the entry point was public and the
same host call refused a section without `Authority`/`Audience`. The core's
configured-section-refuses-startup gate covers `CredProx:Throttling`, `CredProx:Resilience`,
`CredProx:Health` and `CredProx:Metering` (`src/CredProx/Startup/CredProxStartupValidator.cs:191-205`)
and has no `CredProx:CallerToken` row (`rg CallerToken src/CredProx/Startup` finds nothing),
and `AddIdentity`'s own refusal covers only the `registerScheme`-with-no-section case
(`CredProxIdentityBuilderExtensions.cs:49-54`).

Bounded hard, which is why this is LOW and not the Medium the survey proposed:
`CallerAuthenticatorStartupGuard.cs:52-70` still refuses startup for any configured caller
with no way in, a misspelled section name is caught by the unknown-key gate, and nothing here
admits a caller that would otherwise be refused — the failure shape is a deployment quietly
losing an admission mechanism it meant to have (callers who also hold keys keep working by
key alone). Suggested: one startup Information line naming the live admission mechanisms, or a
gate that mirrors the Operations-section rule.

### F-5 — agent sample copy-me hygiene (LOW)

`samples/AgentTokens/appsettings.json:50` commits `"anthropic-key": "credprox-agent-demo-key-replace-me"`
as a live-shaped literal in the secret slot the credential references at `:44`; the page says
so and points at the env var (`samples/AgentTokens/README.md:65`, `:106`), but the shape a
reader copies is "edit this file", which is exactly how a real key ends up committed.
`README.md:111` and `:188` put `AGENT_CLIENT_SECRET=...` and `AGENT_TOKEN="$(cat agent.jwt)"`
on the command line, which lands in shell history and in the child process environment. The
mint walkthrough writes `agent-key.pem` and `agent.jwt` into the sample folder and
`git check-ignore` says nothing covers them (`rc=1` for `agent.jwt`, `agent-key.pem` and any
`*.pem` there); `README.md:210` does tell the reader to `rm` all six files, so the exposure
needs the reader to skip the page's own cleanup step. Suggested: move the placeholder to an
empty value with a comment, use `read -rs` / export-from-file wording, and add the minted
file names to `.gitignore`. The rest of the sample is sound — see the holding list.

### F-6 — `RefreshOn401Options.MaxRetriedBodyBytes` default moved 16x (INFO)

`src/CredProx/Pipeline/RefreshOn401Options.cs:25` is `1024 * 1024`; at `8e41565` the same line
was `64 * 1024` (commit `851e920`). Verified deliberate and parity-motivated (the twin
`ResilienceOptions.MaxRetriedBodyBytes` was already 1 MiB), the XML doc names the twin, and
`CHANGELOG.md:187-189` carries it under `[0.14.0]` as a breaking-behaviour note, including the
line that restores the old cap. Recorded here because it is a public default that changes capacity on a path that
replays a request body with a vendor credential attached. The handler's other guards hold:
an unknown-length body is never buffered and a declared length over the cap is refused before
reading, then re-checked after (`src/CredProx/Pipeline/TokenRefreshHandler.cs:101-113`), and
`RetryNonIdempotent` still defaults to off (`RefreshOn401Options.cs:18`), so the exposure is
opt-in, per in-flight retry, and capped at the configured value. `docs/upgrading.md` does not
repeat it; the CHANGELOG is the record.

### F-7 — host-owned caller policy (INFO)

`src/CredProx/DependencyInjection/CredProxServiceCollectionExtensions.cs:268-281` now keeps a
`CredProxAuth.CallerPolicy` the host registered first, where `8e41565` overwrote it. A host can
therefore install a policy without `RequireClaim(CallerIdentity.CallerClaimType)`. Deliberate
(host-first, ADR-0006 in spirit, stated in the comment) and the pipeline itself enforces the
caller identity independently of the policy, so this is recorded as a surface note rather than
a hole. Related, no behaviour change: the `credprox-token` named client still gets its
redirect-guard configuration applied twice when `.AddIdentity()` runs (LoginExchange leg
marker-guarded, OAuth leg not — `src/CredProx.Identity/DependencyInjection/CredProxOAuthServiceCollectionExtensions.cs:44-50`),
identical stacks both times, same as before the merge.

## Re-attacked and holding

Checked and found intact, listed so the absence of a finding is not read as an oversight:

- **Metric and log value provenance.** Tags are caller, credential, destination, route and a
  fixed status class (`MeteringDiagnostics.cs:17-26`), resolved only from the caller-identity
  feature (`CallerAuthenticationFeature.cs:115`, published behind the registry membership check
  at `:87-95`, so the caller set is configuration-bounded), route metadata names and the YARP
  route id (`CredProxMeteringResponseFeature.cs:132-156`). No path, query, header or body value
  reaches a tag. Vendor-controlled strings do reach *logs* — the response media type in the
  no-reader Debug line (`:257-259`), declared charset and content encoding in the scrubber and
  error normaliser, the `azp` claim in the caller-token refusal log — all identifiers or
  protocol metadata, none secret. The no-reader log is capped at 64 distinct tuples
  (`:46`, `:241-261`); its `ConcurrentDictionary.Count` guard is O(n) on that Debug-only path,
  a rounding error against the cap.
- **M50 wrapper discipline.** The peek forwards every byte and never withholds for parsing
  (`UsagePeekStream.cs:36-55`), the request and response counters forward unmodified
  (`MeteringCountingStreams.cs`), and the disposal asymmetry between them is deliberate and
  documented (`:61-66` vs `UsagePeekStream.cs:136-144`). A metering fault degrades to unmetered,
  never to a refusal or a stall (`CredProxMeteringResponseFeature.cs:99-108`, `:219-227`).
- **M49 fail-closed defaults.** Scrubbing still defaults on (`CredProxScrubbingOptions.cs:21`)
  and `FailClosed` is a new opt-in defaulting false with every refusal path gated on it
  (`ResponseScrubFeature.cs:133`, `:192-197`, `:223-228`, `:238-242`) plus the new refusal of
  `FailClosed` with `Enabled=false`; `Scrubbing:FailClosed` requires `Enabled`. Caller-key
  unknown-key and nested-`HeaderName` refusals, the caller-token `Authority`/`Audience`
  requirements, the loopback-only `RequireHttpsMetadata` opt-out, `MaxTokenAge` sanity, the
  rename refusals (`TokenExchangeOptions.InboundAudience`, `LoginExchangeOptions.DefaultLifetime`
  — a pre-rename config is refused by the per-credential unknown-key gate at
  `src/CredProx/Credentials/CredentialBinder.cs:110-112`, it does not silently bind to nothing),
  and every `IValidateOptions<>` registration were each confirmed present at both revisions, and
  no validator is registered on a named instance the runtime never resolves. The no-argument
  reverse-proxy overload, which used to install a pipeline with no startup validator, now throws
  unless the services entry point ran — a strengthening.
- **M48 freeze.** Twenty previously public plumbing types went internal and none is referenced
  by any published doc, README or sample; every consumer entry point (`AddCredProx`, the chained
  `AddIdentity`/`AddOperations`/`AddAzure`, `WithCredentialType`, `WithCallerAuthenticator`,
  `ICallerStore`) stayed public, and the samples still build against the chained form — the
  solution build at this revision covers `samples/**` (`CredProx.slnx` lists
  `samples/AgentTokens/AgentTokens.csproj` and the rest) and passed with 0 warnings, 0 errors.
  Nothing new went public except entry points and the documented `IUsageReader`; the metering stream
  wrappers stayed internal. No option type overrides `ToString()` in the whole changed set, so
  no default-`ToString` path can print a secret. One stale internal doc reference survives in
  `docs/azure-live-test-plan.md:252`, `:255`, `:394` (old method names and a deleted path) — a
  docs nit, not a published step.
- **M55 `ScopeInAssertion` cannot widen scope.** `scope` comes only from configuration
  (`JwtAssertionProvider.cs:383-394`), is never run through the template expander (unlike
  `Issuer`/`Subject`/`Audience`/`TokenEndpoint` at `:107-120`), so a caller-influenced partition
  cannot inject into it; the claim and the form parameter are mutually exclusive
  (`:142-144`, `:158-160` — one supplier, never both); and turning it on without a `Scope` is
  refused both at startup (`JwtAssertionOptionsValidator.cs:66-68`) and on a directly
  constructed provider (`JwtAssertionProvider.cs:385-392`, whitespace included).
- **M45 findings, re-attacked on the moved code.** F-1/R-1 redirect refusals are present in all
  three guard copies (`IdentityRedirectGuard` call sites `JwtAssertionProvider.cs:178-196`) with
  the status named and never a URL or body. F-2 escaped-echo scrubbing holds (`ScrubbingStream.cs:24-29`,
  `:348-353`, tests `JsonEscapedEchoTests`, `JsonEscapedStreamingTests`,
  `CredProxSecretScrubberEscapeDecodeTests`, `CredProxScrubberEscapeFamilyTests`). F-3
  uninspectable classes are now either refused (option on) or forwarded with a class-naming
  warning, and an SSE event over the 64 KiB frame cap degrades to byte-stream hold-back and is
  still scrubbed rather than passed raw (`EventScrubbingStream.cs:22-28`, `:274-282`); the
  documented residual is a secret split across an *event boundary*, which the framing cannot see.
  F-4 caller `Authorization` and `Cookie` are now stripped on every route with `off` as the only
  opt-out (`HeaderHygieneFeature.cs:100-104`, `:117-121`). F-5 third-party exception text is
  logged as a type name, and the metering reload guard follows the same rule
  (`CredProxMeteringReloadGuard.cs:126-132`). F-7 stage pinning still puts the scrubber ahead of
  every same-stage response feature, including a host-registered normaliser, so `vendor_detail`
  can only carry scrubbed bytes (`CredProxPipeline.cs:56-64`).
- **Consent URL sanitiser (M47 F-9).** Widened rather than narrowed: the whole URL is scanned
  raw and percent-decoded against both the request's injected secrets and the credential's own
  configured secret members, a parameter *name* containing `secret`/`assertion`/`password` or
  named exactly `access_token`/`refresh_token` marks a leak whatever its value, and only the
  escaped name reaches the log (`CredentialAttachFeature.cs:280-386`). Its honest limit is
  stated in the file: the member-name list is best-effort over plugin option shapes.

## Not covered

- No live or billable call, no container tier: nothing here observed a real vendor, a real
  Keycloak, or real TLS termination. YARP and DI framework semantics were read from this
  repository's usage, not probed against a running host.
- No runtime log capture. The log-hygiene statements above are source readings of what is passed
  to the logger, not a capture of emitted lines through a real provider.
- No fuzzing was run in this pass, and `tests/CredProx.Fuzz` targets were not extended here. The
  builder's parallel slice-3 work (reader fuzz targets, redirect-guard drift prevention, the
  caller-token clock seam) is *not* included in this pass and lands separately.
- Single-machine measurements, one process, no concurrency: the F-2 numbers are per-response
  costs with no thread-pool contention in the loop, so they understate the multi-request effect.
  F-2's 64 MiB figure is an extrapolation from two measured points, labelled as such.
- net10.0 only: the libraries target net10.0 only (M5 gate, 2026-10-14) and CI installs
  10.0.x — there are no net8.0 paths in this repo, locally or in CI.
- The public-surface review is a diff review of `src`, not a binary-compatibility check of the
  produced packages, and the API-frozen consumer-experience question was assessed from docs and
  samples rather than from an external consumer project.
- Not treated as findings, and deliberately so: trusting a provider's own usage report at all
  (ADR-0008's stated stance — usage that is not reported is unmetered, never guessed), the
  documented "secret split across an SSE event boundary" residual, and `FailClosed` defaulting
  off. Each is a recorded decision, not an oversight; F-1 and F-2 argue only about the missing
  bound on top of that stance.

## Where the fixes belong

No `src` change was made on this pass. F-1, F-2, F-3 and F-4 are library-behaviour items routed
to the lead for scheduling; F-5 is a sample-and-`.gitignore` change; F-6 and F-7 are records,
not requests. The attack cells ship with this document and are green at this revision: if a
later change caps the reported count or removes the re-walk, those cells are the ones to flip
into the fix's own witness.

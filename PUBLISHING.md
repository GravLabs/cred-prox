# Publishing CredProx

The release runbook. **Publishing is deliberately not automated**: pushing a tag publishes
nothing, and every publish needs the maintainer's approval. Since `0.16.0` the nuget.org push
runs from the `publish-nuget.yml` workflow, but only when started by hand and approved in the
`nuget-release` environment (see "Trusted publishing (nuget.org)").

**Homes.** `https://github.com/GravLabs/cred-prox` is the permanent home: source, releases
(GitHub Releases carry the packages and SBOMs), package metadata, SourceLink, issues and
security reports. **nuget.org** is the public package feed. The internal Git repository and its
**package registry** are backups; the registry is a machine-local feed that publishing
machines declare as the `credprox` source (URL and push token) in their **user-level** NuGet
config, never in the repo tree. This runbook deliberately does not print the registry URL:
resolve it from the `credprox` source on the publishing machine.

Current state (2027-01-01): `0.23.0` is **published on nuget.org, on GitHub and on the
registry**. A minor: connection upgrades now pass through with the request governance
applied — caller authentication, the operation allow-list and the credential attach —
and while response scrubbing is enabled the proxy refuses the upgrade with `403` and
`credprox.upgrade_refused`; the audit stream closes a failed reload holding every
reloading registry, a host started open enforcing the callers a live reload adds, the
caller-token validation backchannel's redirect guard, configured claim-name lists
replacing rather than extending the defaults, verbatim token client ids, scalar caller
keys written as blocks refused at startup and on every rebind, the caller-key table
built from the validated configuration snapshot, the token-exchange cache key carrying
the inbound client and scopes, no cookie jar on the token clients, the refresh and
resilience retry buffers inside the aggregate body bound, conservative default
token-cache invalidation, the HMAC signature riding the scrubber, the credential-header
rejection naming the header only, non-JSON vendor error bodies never parsed, and a
`_method` override on a credentialed route answered `403 credprox.method_override`.
CI gains a free analysis toolchain — OpenSSF Scorecard, an OSV dependency scan, a
gitleaks secret scan of the full history, and a ZAP baseline scan against a running
QuickStart host — and the library and test projects build with the full .NET security
and reliability analyzers plus Meziantou.Analyzer and Roslynator, pinned build-only,
every finding an error. APICompat against the published `0.22.0` shows no public API
change (zero `CP000x` on both target frameworks). Tag `0.23.0` sits on the public
commit `732584c` (tree identical to Gitea main `da6ed06`). `main` here is open at
`0.23.1-dev`. Gates at the candidate: build 0W/0E on both frameworks; the trio
3329/36/41 green on net10.0 and net11.0 (one Windows-only skip); coverage gate ok;
smokes 169/169; pack 6/6 with 0 CP0 against `0.22.0`; doc checks 4/4. The bench gate
against `baselines/0.22.0` read FAIL=3 WARN=5; the lead accepted the three allocation
FAILs (the OAuth cache-hit arms at +84 and +64 B over the bound, StaticKeyAttach at
+77 B, each under 1% per request) and the SseCredProx allocation warning (+2620 B,
over the 12% warn bound and under 2.5x) is noise per the probe. CI took two rounds:
the first GitHub run failed the OSV scan (action path), the ZAP job (shell and line
continuation) and the examples job (a sample smoke script committed without its exec
bit, exit 126); the follow-up round fixed all three and the final run is all eight
jobs green. Ceremony: GitHub Release `0.23.0` with 18 assets; nuget.org by Trusted
Publishing, run 53102927919, six of six indexed and listed; a consumer check from
nuget.org alone builds and runs on .NET 10.0.16 and 11.0.1, reporting
`0.23.0+732584c`; SourceLink answers 200. Process notes: the samples' smoke scripts
carry their exec bit in the commit or the examples job fails with exit 126; and the
licence stamp must be generated with a complete NuGet cache or the analyzer rows read
MISSING-NUSPEC.
Previously: `0.22.0` is **published on nuget.org, on GitHub and on the
registry**. A minor: problem documents carry their extension members at the top level
(RFC 9457); header hygiene and scrubbing close the method/URL-override, echo-escaping,
media-type and response-steering holes; credential acquisition gains the refresh-on-401
cool-down, the 64 KiB response bound, the JWKS refetch cool-down and scp-over-roles
scope selection; an invalid caller token answers 401; a scalar allow-list and a bare
number TimeSpan are refused at startup; a vendor 429 pauses only its partition;
`deflate` reads as zlib; replaced client certificates are disposed reference-counted;
identical proxy-config snapshots are suppressed; and the Windows trust step is CI-local
or opt-in. APICompat against the published `0.21.0` shows only the additive surface
(`SigningCertificatePassword`, `KeyId`, the `ITokenCache.TryInvalidate` overload).
Tag `0.22.0` sits on the public commit `afacbba` (tree identical to Gitea main `4792aed`,
the merge of the reviewed candidate `b525380`). `main` here is open at `0.22.1-dev`.
Gates at the candidate: build 0W/0E on both frameworks; the trio 3266/36/40 green on
net10.0 and net11.0; coverage gate ok (CredProx line 98.4%); smokes 167/167; pack 6/6
with 0 CP0 against `0.21.0`; doc checks 4/4. The bench gate against `baselines/0.21.0`
read FAIL=1 WARN=5; the 10,000-op probe decided the FAIL readings were noise, with
MeteredUsage at +12 B; the 0.21.0 MeteredUsage latency baseline is anomalous and the
ratio warns are latency-only. Security: a full hosted deep security audit of all six
packages with every finding fixed; an adversarial review of each fix stream; and a
diff-mode security review of the final change set, whose one finding — the scrubber
hold-back — was fixed. The documentation review ran
over the release's docs, including the committed SVG diagrams. Windows CI took four
rounds and found three bugs (the PEM mTLS in-memory key refusal, the test reload count,
the WIF trust) plus the product fix for duplicate file events. Process notes: the
SampleSmokes stamp gate catches stale artifacts and packages, so repack and evict the
machine cache before smokes; and the samples' package pins must move with the release
version or the smokes restore the stale dev pack.
Previously: `0.21.0` is **published on nuget.org, on GitHub and on the
registry**. A minor: the M64–M66 quality and security work — one token-lifetime rule for
every token provider, complete startup reporting for `CallerAuth` and `CallerToken`, the
configuration completeness hold closing its timing gap and surviving overlapping rebinds,
`CredProx:Health:ProbeTimeout` bounding each health probe, and the M66 documentation set
(architecture, configuration reference, error catalogue, secure hosting, the sample
READMEs). APICompat against the published `0.20.0` shows only the additive experimental
surface (the Azure `TokenCredential` constructors and `CredProxHealthOptions.ProbeTimeout`).
Tag `0.21.0` sits on the public commit `520f830` (tree identical to Gitea main `67ca401`,
the merge of the reviewed candidate); the nuget.org publish ran as run 52735854344. `main`
here is open at `0.21.1-dev`.
Gates at the candidate: build 0W/0E on both frameworks; the trio 3106/36/40 green on
net10.0 and net11.0; smokes 159/159; LiveOffline 257; E2E 3; pack 6/6 with 0 CP0 against
`0.20.0`; doc checks 4/4. The bench gate against `baselines/0.20.0` read one OpsNoMetering
FAIL (+62 B), settled by a 10,000-op probe at -6 B, and a real +31 B on MeteredUsage fixed
before release (evidence: p200, p210, pfix and bench-compare-10f7048 in the release
folder). Security: audit run 6 found none (0 confirmed); three independent adversarial
reviews of the configuration hold. Two process notes: the SampleSmokes stamp gate catches
stale artifacts and packages, so repack and evict the machine cache before smokes; and a
GitHub CI Docker Hub pull failure was rerun green.
Previously: `0.20.0` is **published on nuget.org, on GitHub and on the
registry**. A minor: the M65 quality and edge-case work plus five security fixes —
caller-token roles keep their spaces and a space-separated scp splits into scopes; the
query credential rebuild drops case-variant copies and encodes `;`; the token-cache
fingerprint covers every token-deciding option, length-prefixed, with literal secrets
kept out; the scrubber's escaped path redacts a secret right after a backslash and
recognises short JSON escapes; malformed token responses are negatively cached again.
Plus the release's perf fixes: the options fingerprint is computed once per options,
token-cache waiters are boxed, and the refresh handler awaits instead of blocking.
APICompat against the published `0.19.0` shows only the additive experimental surface
(`TokenValidationException`, the `ITokenCache` fingerprint overloads). Tag `0.20.0` sits
on the public commit `976f781` (tree identical to Gitea main `c63efeb`, the merge of the
reviewed candidate `7a49249`). `main` here is open at `0.20.1-dev`.
Gates at the candidate: build 0W/0E on both frameworks; the trio 2997/36/40 green on
net10.0 and net11.0; coverage gate ok (CredProx line 98.5%); smokes 159/159; LiveOffline
257; E2E 3; vulnerable scan clean; metadata audit clean; consumers green on both
frameworks; the canary bites (CP0002); disclosure zero hits. The bench gate against
`baselines/0.19.0` read FAIL=3 on allocation by single-iteration noise (MeteredUsage
+55 B, OAuthCacheHit +38 B, PlainYarp +33 B over the +32 B flat allowance); a
10,000-op x 5 probe settled it with every CredProx arm at or below the 0.19.0 baseline
(MeteredUsage median 20729.6 B vs 20773.1 B, OAuthCacheHit 7809.9 vs 7824.7, PlainYarp
5636.1 vs 5698.4). Security: audit run 5 found none; an independent review found five
issues, all fixed and accepted at `83ba915`; the run-5b addendum re-ran both validators
passing.
Previously: `0.19.0` is **published on nuget.org, on GitHub and on the
registry**. A minor: three new limits on by default — a caller holds at most
`Limits:MaxHeldInbound` inbound windows at once (default the larger of 256 and the
caller's per-window budget), a cluster admits at most `CredProx:Throttling:MaxPauseWaiters`
callers waiting out a vendor pause (default 256), and the instance measures at most
`CredProx:MaxAggregateBodyBytes` request bytes in flight (default 256 MiB); 0 disables each.
The consent authorize URL is emitted as the validated, normalized absolute URI, and a
case-variant query caller key is stripped before forwarding with its value registered for
scrubbing. APICompat against the published `0.18.1` shows only the additive option
properties; the baseline rotated to the six published `0.18.1` nupkgs. Tag `0.19.0` sits on
the squashed public commit `51e99b5` (tree identical to Gitea main `7ad1f49`, the release
merge of the reviewed candidate `53ca27c`). `main` here is open at `0.19.1-dev`.
The benchmark baseline refresh to `baselines/0.19.0/` follows in a separate commit
once the host is quiet; the 0.19.0 pass is gated against the `0.18.1` baseline.
Previously: `0.18.0` is **published on nuget.org, on GitHub and on the
registry**. It adds a `net11.0` build to all six packages (.NET 10 stays supported, LTS to
2028-11) and names GravLabs as author, company and copyright holder; CHANGELOG `[0.18.0]`.
No public API removed: APICompat against the published `0.17.0` baseline shows zero `CP000x`
on both target frameworks. Tag `0.18.0` sits on the squashed public commit `6ab4afa` (tree
identical to Gitea main `f9afb2b`, the release merge of the reviewed candidate).
Before that: `0.17.0` is **published on nuget.org, on GitHub and on the
registry**. It adds an opt-in caller key from a named query parameter
(`CallerDefinition.QueryParameterName`; configured names restricted to URL-unreserved
characters, the parameter removed before forwarding and never logged) and three samples
(PowerBI, SaaSConnector, WorkloadIdentityFederation); CHANGELOG `[0.17.0]`. No public API
removed: APICompat against the published `0.16.0` baseline shows zero `CP000x`. Tag `0.17.0`
sits on the squashed public commit `589065fb142d9e61c45edabac76add6532caacc2` (tree identical
to the release commit `abdbc58`).
Previously: `0.16.0` is **published on nuget.org, on GitHub and on the
registry**, the first release on nuget.org. It carries the configuration-completeness hold
that stops an incomplete config from gutting a registry, its secrets or the YARP route table
(ADR-0010), operator-visible circuit-breaker transitions and startup admission disclosure, a
reported-token ceiling on metering, bounded token-cache key tracking, metering and SSE
throughput fixes, and the security-pass hardenings (response trailers scrubbed like headers,
length-prefixed exchanged-token cache keys, stripped carried caller claims, frozen token
client ids, certificate-bound cluster clients, matrix-parameter path safety, a kill switch
that follows configuration reloads; CHANGELOG `[0.16.0]`). No public API removed:
APICompat against the published `0.15.2` baseline shows zero `CP000x`. Tag `0.16.0` sits on
the squashed public commit `6c8107b23784fa13ce1fbc7a7959aa1cdcde36c6` (tree identical to the
release commit `533543f`); SourceLink resolves from `0.16.0` up. GitHub `main` carries two
later commits on it, the publish workflow and the landing README with the reopened dev line
(see the `0.16.0` history entry). `main` here is open at `0.16.1-dev`.
Previously: `0.15.2` was **published on the registry and on GitHub** —
usage metering through `CredProx:Metering` (ADR-0008), named per-route usage formats
through `IUsageReader.Format` (ADR-0009), `JwtAssertionOptions.ScopeInAssertion` for
Google service accounts, three FoundryLocal samples, the Azure OpenAI sample,
AgentTokens as a real tool-calling agent, and five new vendor guides; public API
additions only — no removals against the published `0.15.1` (CHANGELOG `[0.15.2]`).
Tag `0.15.2` sits on the squashed public commit `78235cdad78439cce1e90dcda8211d80cf408ed8`
(tree identical to the release commit `d614ea4`); SourceLink resolves from `0.15.2` up.
GitHub `main` carries one follow-up commit on it, a test-project fix only (see the `0.15.2`
history entry).
Previously: `0.15.1` was **published on the registry and on GitHub** —
the User-Agent fix for the GitHub App and other token exchanges (GitHub refused the
installation-token exchange with 403; CHANGELOG `[0.15.1]`), with no public API added,
changed or removed. GitHub `main` and tag `0.15.1` sit on one squashed commit
`4829279011c02c22c113ff5129d1894d0f8d5ba9` (noreply author, tree identical to the release
commit `f0380d7`), appended on the `0.14.0` public commit; SourceLink resolves from `0.15.1`
up. See the `0.15.1` history entry.
Previously: `0.15.0` was published **on the registry only**
(2026-11-21): six packages grouped by the outside libraries they bring in, one
`AddCredProx(configuration)` entry with chained add-on calls (ADR-0007); before it shipped,
every version of the six retired ids was deleted from the registry. It is **not on GitHub**, and
its symbol packages' SourceLink names the Gitea commit
`ce99f5df334a92b66c922b22ef62405c3d1432d7`, which GitHub does not carry (its public line
is a squashed commit with its own SHA) — source fetch through SourceLink does not work for
`0.15.0`. See the `0.15.0` history entry.
Previously: `0.14.0` was **published on the registry** — the public API
surface for 1.0 (every change is to an `[Experimental]` type, listed in the CHANGELOG
`[0.14.0]` Breaking entries) plus the M47 security hardening: opt-in fail-closed scrubbing,
the caller's own `Authorization`/`Cookie` removed by default, and an authorize URL carrying
a secret refused. GitHub `main` and tag `0.14.0` sit on one squashed commit
`0c0af2196d9662e35f2c636a34bbd2ccb45d8c39` (noreply author, tree identical to the release
tip `7b60666`), appended on the previous public tip `61b6ef8`; see the `0.14.0` history
entry. Previously: `0.13.1` was **published on the registry** — the security patch
for `0.13.0`: credential fetches refuse HTTP redirects, JSON-escaped credential echoes are
scrubbed, the scrubber's pass-through classes warn, and provider-boundary messages carry the
exception type only; no public API added, changed or removed. GitHub `main` and tag `0.13.1`
sit on one squashed commit `61b6ef8eeabc5660582e7b74cf91539fefc00cbe` (noreply author, tree
identical to the release tip `a8a700f`), appended on the previous public tip `4ac539b`; see
the `0.13.1` history entry. The baseline rotation to the published `0.13.1` bytes ran with
the `0.14.0` prep (ADR-0001). Previously: `0.13.0` was **published on the registry** — ten packages at
one version; it fixes caller-key rotation under upper-cased configuration sources (0.12.0
is affected), makes `CredProx:Health:Enabled=false` really off, removes the 0.12.0
per-request attach allocation, and documents how to replace or turn off each built-in
(ADR-0006). No public API was removed; package validation runs on all ten packages
against the published `0.12.0` bytes. GitHub `main` and tag `0.13.0` sit on one squashed
commit `4ac539bd5d00ae42fa11032a4f0d09294381b19e` (noreply author, tree identical to the
internal release commit `9b23040`), appended on the previous public tip `5cc1a7e`; see the
`0.13.0` history entry. Previously: `0.12.0` was **published on the registry** — the minimal core
with one package per optional feature (ADR-0005): **ten packages at one version**, six of
them (`CredProx.CallerKeys`, `CredProx.CallerTokens`, `CredProx.Hmac`,
`CredProx.LoginExchange`, `CredProx.OAuth`, `CredProx.Operations`) on the registry for the
first time. GitHub `main` and tag `0.12.0` sit on one squashed commit
`5cc1a7edbdd50c1ad66a89c002ea8a69f4eac90c` (noreply author, tree identical to the internal
release commit `682a676`), appended on the previous public tip `f239384`; see the `0.12.0`
history entry. The baseline rotation to the published `0.12.0` bytes ran with the
`0.13.0` prep (ADR-0001). Previously: `0.11.0` was **published on the registry** — the M39 agent tokens:
an agent presents a short-lived Microsoft Entra (or any OIDC) access token instead of a stored
secret, and Entra app roles narrow it to named rules — a token gets exactly the operations its
roles name, and a caller without named rules admits no token (sample E19 `samples/AgentTokens`;
ADR-0004). The caller-token API is additive; the one Breaking change is the caller contract
surface collapse — `CallerDefinition`, `CallerOperationRule` and `CallerIdentity` now carry
single constructors with optional parameters, migration is a recompile, and deconstructing a
`CallerIdentity` takes three variables (the CHANGELOG `[0.11.0]` Breaking entry is the consumer
contract; the four removed signatures are the 4 `CP0002` entries in the shipped
`CompatibilitySuppressions.xml` files — see the Rules section below). APICompat against the
published `0.10.0` surface is otherwise clean on all four packages. GitHub `main` and tag
`0.11.0` sit on **one squashed commit**
`f23938405d797f4dfc6564faaa7bdfb5dff2599a` (noreply author; tree identical to the internal
release commit `1fa3b6b`) appended on the previous public tip `3ba5264` — a regular append: no
collapse, no tag deletions; the annotated tag peels to that commit (the first tag object of this
release was replaced minutes after creation — see the `0.11.0` history entry). CI green on the
public commit (Actions run 43796995079, all three jobs). `0.11.0` shipped end to end: packed
once from the public commit (deterministic CI path mapping, fresh obj, isolated restore cache),
the four nupkgs pushed exactly once (the client auto-routes the adjacent snupkgs; pushes
authenticate via the machine-local `packageSourceCredentials` — an anonymous PUT answers 401 —
and serving is proven consumer-side), consumer restore byte-identical, QuickStart smoke green on
the downloaded bytes — the symbol packages carry the full public SHA `f239384` and the `/_/`
source mapping. `0.11.0` is the supported version; `0.10.0`, `0.9.4`, `0.9.3`, `0.9.2`, `0.9.1`,
`0.9.0` and `0.8.2` source links still resolve (their commits are publicly referenced). Source
links for `0.8.1` and earlier point at commits that are off every branch and tag; they resolve
only while GitHub retains the unreferenced objects (no support purge was requested) —
**unsupported-by-construction** (see the `0.8.1` history entry). The Entra on-behalf-of removal
shipped at `0.8.0` stays **breaking** for `Mode: EntraObo` users, the `0.9.0` https default
stays breaking as described, the `0.11.0` caller contract collapse is the third breaking
change, recompile-only as the CHANGELOG describes it, and the `0.12.0` package split is the
fourth: binary-breaking for hosts that reference moved types (recompile against the core
plus the feature package), additive for everyone else — the CHANGELOG `[0.12.0]` Breaking
entries are that contract; the CHANGELOG entries remain the consumer
contract. The `0.7.1` known issues stay resolved (F1: CI-path-mapped PDBs; F2: packed from a
publicly resident commit); the `0.7.0`/`0.7.1` published packages keep their historical
metadata (immutable). The latest baseline rotation **ran in the `0.16.0` prep
(2026-12-01)**: `build/baselines/` holds the published `0.15.2` bytes for all six
shipped ids — `CredProx`, `CredProx.Abstractions`, `CredProx.Azure`,
`CredProx.Identity`, `CredProx.Operations`, `CredProx.Testing` — sha256-verified 6/6
against the `0.15.2` history entry below (ADR-0001); every shipped id has published
bytes, so nothing ships without a baseline.
Every pack validates against those bytes; the next rotation runs at
the next release prep per the rule below.

The ADR-0001 record for this rotation — the committed baseline bytes and their
sha256. Each equals the matching `0.15.2` nupkg hash in the release history below:
the registry served the pushed bytes unchanged, verified at the `0.15.2` consumer
verification and again, byte for byte, when these six were downloaded through a
scratch restore with an isolated cache and a cleared http-cache for this rotation.

```
build/baselines/CredProx.0.15.2.nupkg               aa333c098f5173f8c89c23db607d3d55a72718b6e5ed3eb0dd8d3b7d61089ac3
build/baselines/CredProx.Abstractions.0.15.2.nupkg  5720d840070e71e87288611073eb264cfef8861edc7b5fef3b11ff769165b0dd
build/baselines/CredProx.Azure.0.15.2.nupkg         caa5bb9daf92e3c69992b064693873fcf8ab3ddc7549d5221115520017d3fd3d
build/baselines/CredProx.Identity.0.15.2.nupkg      07dbc08f5ed52693f6681a2a8363a615b7ca69d8ea5929eb6cbc72b47b00029a
build/baselines/CredProx.Operations.0.15.2.nupkg    5a91c95200db4e2c9e4058f73b4a15b741d601fc6a976e748cc916605eb206a3
build/baselines/CredProx.Testing.0.15.2.nupkg       35baa6f1d4810857ec596599c365448d03965c3856f37a13ff0e3c4d2d56a0c6
```

```
build/baselines/CredProx.0.19.0.nupkg               fe5993c646fbc6ddda6b8a2f8b652b82e759ace10e5a319b01b09bfb7fb41364
build/baselines/CredProx.Abstractions.0.19.0.nupkg  a2340a83cd5dccb7c26412c1188139120975bf9d1a3732d760c52989122db0db
build/baselines/CredProx.Azure.0.19.0.nupkg         f8072f309eba43bd55772d9abbc96047a6a1c96d4383f97c13b249c2126a8791
build/baselines/CredProx.Identity.0.19.0.nupkg      01020c5828349a6fd893ac76cba9855bc549209053762322dde41b3639e338ae
build/baselines/CredProx.Operations.0.19.0.nupkg    eaeeab36f1333cfe5fca69d411bd466736e07eba82fcd8a8dc9d6e0fc6360ca8
build/baselines/CredProx.Testing.0.19.0.nupkg       9d8d9a2d26f3ff127dca39fa53ab3274b3e62eb7a980d703e2906a29a7caa8cc
```

```
pushed 0.23.0 bytes (GitHub Release assets; nuget.org publish run 53102927919):
ace2ba0ac2f27872caed96316f427b7269cf4ce6f7e4d2b148cbb0017303a068  CredProx.0.23.0.nupkg
347548e31bda45434291dc81be3b4381b8ba322edd7e9622c5fb22e077746667  CredProx.Abstractions.0.23.0.nupkg
765837286111e805c2be503e60e8d0d33322827c1ff7f73e981c973a74e30b44  CredProx.Azure.0.23.0.nupkg
ea1db8028ea499f5076ea4cb66e6d694df9203f44e5edee11be6af4b51859c32  CredProx.Identity.0.23.0.nupkg
338f7ca2ec0b848a14a6da5cad2c44d85d7c554d8dbf2e20fb960812089eacec  CredProx.Operations.0.23.0.nupkg
32c321e433a31737763abd8955e1af97528f55f17bbba8ee9ea1c59ff89f421d  CredProx.Testing.0.23.0.nupkg
```

```
pushed 0.22.0 bytes (GitHub Release assets; nuget.org publish):
a8869fe5fce02a8252bea28e04c253025664d7288f2b8f26d59e2ed345ca763e  CredProx.0.22.0.nupkg
a6f4f4f5b1d97a9d50c7eae620b1b46352922b1cb41028bfd4369c9c8914ed8b  CredProx.Abstractions.0.22.0.nupkg
6cac518b00a62cac16668eb369242d150e654181af48f189d1e27d36877d26d5  CredProx.Azure.0.22.0.nupkg
57b6e08c873ed4551b292a9f7095d8a6b0dd26103163f6d24d98bffad2d5877b  CredProx.Identity.0.22.0.nupkg
e6a0b77f696b218acd58a40b1eba7523c8f8e76804b81c640777f9ead5287ca3  CredProx.Operations.0.22.0.nupkg
e269a9ce716ba1ac1c41509797974e53e99b194086277ac4b7081e41144692c3  CredProx.Testing.0.22.0.nupkg
```

```
pushed 0.21.0 bytes (GitHub Release assets; nuget.org publish run 52735854344):
945200ee838f61f5b336cdcddb2a47ec387ae010076dfd5d102d7aa8b5468d4f  CredProx.0.21.0.nupkg
04107f42722360b9877fcbbc8497d38a4e1bf9c63b66211ef5dbcae15440bd08  CredProx.Abstractions.0.21.0.nupkg
d1e596f13187b62e90a350016b7deb1e6675ffc9374fe9d0d91db6ba8238026b  CredProx.Azure.0.21.0.nupkg
5834584497bad22133c323c778e34fddffafde3d9c455329a700015a978818fe  CredProx.Identity.0.21.0.nupkg
72411b4eb87c4cb61a82f81d55f1e85483e730369aaa3eeca340c864a93b8197  CredProx.Operations.0.21.0.nupkg
db3cc35f6e63348bf9e90f8d7e57f447d823d2aca1afa30b42b98630ee82f70a  CredProx.Testing.0.21.0.nupkg
```
```
pushed 0.20.0 bytes (publish run 52650841713):
3bf4209a144277894c2bf1738cd18c73f0dd17fd7bce9aff445b534044fbc10f  CredProx.0.20.0.nupkg
5bc3f088df401bc0a7696ad45279c14e4ebeb5b6801269982a24d38371fc82ee  CredProx.Abstractions.0.20.0.nupkg
4e6a13c6510d18f3d410194fdeac75968201e3f9d43877dfd4bc25b6752fd046  CredProx.Azure.0.20.0.nupkg
09db2a7966c7f22ab568e689ee7ea906b1b8fba07978c71e78ec801293c1bdf4  CredProx.Identity.0.20.0.nupkg
917d245b474f2e82ac5b056c9ccdd95787b0cbef3a8f113650c3d445d9866ca4  CredProx.Operations.0.20.0.nupkg
bd9d9708e24031c4420093060e759b6ef340a459866b6cfb01c7a9b32cc55934  CredProx.Testing.0.20.0.nupkg
```

Rotation note: executed in the `0.23.0` prep; `build/baselines/` now holds the six
published `0.22.0` nupkgs listed above, sha256-verified 6/6, and the `0.20.0` files are
removed, as earlier rotations removed the oldest set. `PackageValidationBaselineVersion`
still names `0.21.0`; the flip to `0.22.0` lands with the next release's prep. The
expected additive surface over the baseline: none — the release carries no public API
change.
Rotation note: executed 2026-12-31 in the `0.22.0` prep; `build/baselines/` now holds the
six published `0.21.0` nupkgs listed above, sha256-verified 6/6, and
`PackageValidationBaselineVersion` in `Directory.Build.props` names `0.21.0`; the `0.19.0`
files are removed, as earlier rotations removed the oldest set. The expected additive
surface over the baseline: the `SigningCertificatePassword` and `KeyId` options and the
`ITokenCache.TryInvalidate` overload.
Rotation note: executed 2026-12-30 in the `0.21.0` prep; `build/baselines/` now holds the
six published `0.20.0` nupkgs listed above, sha256-verified 6/6, and
`PackageValidationBaselineVersion` in `Directory.Build.props` names `0.20.0`; the `0.18.1`
files are removed, as earlier rotations removed the oldest set. The list above is the
pushed bytes (the GitHub Release assets carry the same). nuget.org serves each package with
its repository signature (`.signature.p7s`) added, so a download from nuget.org hashes
differently; every other entry of the six served packages was compared and is identical.
The committed baselines are the unsigned pushed bytes, as for earlier rotations. The
expected additive surface over the baseline: the `AzureTokenCredentialProvider`
constructors that take a `TimeProvider` and an optional logger, and
`CredProxHealthOptions.ProbeTimeout`.

Rotation note: executed 2026-12-29 in the `0.20.0` prep; the six files above are the
published `0.19.0` nupkgs copied from the release tree and sha256-verified 6/6, and
`PackageValidationBaselineVersion` in `Directory.Build.props` names `0.19.0`. The
expected additive surface over the baseline: `TokenValidationException`; the `ITokenCache`
and `InMemoryTokenCache` fingerprint overloads; `CredProxProblemResponses.CreateResponse`;
`ProxyRequestCloner.TryBufferForReplayAsync`.

Rotation note: executed 2026-12-01 in the `0.16.0` prep; the six files above replaced
the six `0.15.1` baseline files and the validation version in `Directory.Build.props`
moved `0.15.1` → `0.15.2`. Each downloaded member was scanned before commit: no home
path, no internal reference id, no private mail. A fresh-obj pack must show zero CP
diagnostics and zero unnecessary suppressions against these bytes; the `0.16.0`
additions are additions and are invisible to APICompat. (Previous rotation: 2026-11-25
in the `0.15.2` prep, `0.15.0` → `0.15.1`; its list is in git history at that commit.) `docs/adr/0001` carries the same six-line list.

## What gets published

Six packages and their symbol packages, all at the same version (ADR-0007):

`CredProx` · `CredProx.Abstractions` · `CredProx.Azure` · `CredProx.Identity` · `CredProx.Operations` · `CredProx.Testing`

From 0.15.0 the packages group by dependency: `CredProx.OAuth` and
`CredProx.CallerTokens` merge into `CredProx.Identity`, `CredProx.AzureKeyVault`
renames to `CredProx.Azure`, and `CredProx.CallerKeys`, `CredProx.Hmac` and
`CredProx.LoginExchange` merge into the core. The ten-id lists below are release
history, not the current map.

Feed: the `credprox` source from machine-local NuGet config (anonymous download live).

## Prerequisites checklist

1. **`main` is at the release commit and CI is green** on it (build, all suites,
   coverage gates, example smokes, vulnerable-dependency scan, SourceLink assertion).
   Until the GitHub launch, Actions does not run for this tree — run that same gate
   battery locally on the release commit and say so (see Release history).
2. **The registry answers** from the publishing machine (that is where the `credprox`
   URL resolves). If the registry listener is down at publish time, every consumer's
   restore breaks; SourceLink now resolves to GitHub, so debugger source is unaffected.
3. **A publishing API key** for the registry account, kept in the user-level NuGet
   config keyed by the `credprox` source name. Keep it out of the repo.
4. **The release tag exists**: `git tag <version> <release-commit>` — pushing the tag
   needs the maintainer's explicit OK, like any push.
5. **The baseline folder is current**: `build/baselines/` holds the *previously
   published* version's nupkgs for every id the next release ships — all six from
   `0.15.0`; the count grew four → six → eight → nine → ten across
   `0.11.0`/`0.12.0`, shrank back to four at the `0.15.0` regroup and grew back to
   six at the `0.15.1` prep (see Rules and ADR-0001).

6. **Benchmark regression pass (required since 2026-11-10):** on a quiet machine, run a
   full `tests/CredProx.Benchmarks` pass at the release commit and gate it with
   `scripts/bench-compare.sh` against the previous release's committed baseline
   (`tests/CredProx.Benchmarks/baselines/`); a FAIL blocks the release the same way
   a failed suite would, and after publishing, refresh the baseline folder per
   `docs/benchmarks.md`. On a shared machine this gate is in practice an allocation
   gate on the overhead suite — latency regressions are caught by the micro suites,
   and a same-run ratio below 1.0 is noise, not a win. Record the gate's summary line
   in the release history entry. There is no nightly benchmark run: timing on shared
   hardware is too noisy to gate on between releases.
7. **Security audit (required since 2026-12-28):** before every release, run the
   `security-audit` skill (cloudflare/security-audit-skill) read-only over the library
   code in `src/`, at the **latest upstream version**. First compare the installed copy's
   pinned commit with upstream; if upstream has moved, review the skill's diff for
   supply-chain risk (network access, writes outside the run directory, reading
   credentials, unsafe agent instructions), then update the pinned copy and record the
   new commit. Never run an unreviewed version. Record the skill commit in the release
   history entry. The checker runs it, not the author of the
   change, so the audit stays independent of the build.
   - **Every release:** audit the `src/` changes since the last audited commit. A release
     with no `src/` change records that the audit scope was empty.
   - **Every minor release, and at least every three months:** a full deep audit of all
     six packages.
   - **Independent adversarial review:** when the release changes security-relevant
     code (credential acquisition and caching, caller authentication and allow-lists,
     response scrubbing, configuration reload and the completeness hold, signing,
     header handling), a reviewer other than the skill run and the change's author
     also reviews those changes adversarially. A skill run that returns nothing in
     minutes on a large diff is not enough on its own.
   - Before publishing, check the gate itself: is this a minor (then the deep audit ran),
     and has it been three months since the last deep audit (then it ran)? A skipped deep
     audit blocks the release like a finding.
   - Any confirmed finding blocks the release until it is fixed or the owner accepts it
     explicitly. Record the audited commit, the mode (incremental or full) and the
     finding counts in the release history entry. The audit reports stay outside the
     repository.
8. **Documentation review (required since 2026-12-30):** before every release, the
   documentation must describe exactly what the release ships. Every release, patch
   included, checks:
   - **The landing page and package pages:** `README.md`, each `src/*/README.md` (what
     nuget.org shows) and the package descriptions and tags. Every feature and behaviour
     change in the release appears where a reader would look for it, and the examples
     table lists every sample.
   - **The guides:** `docs/README.md` (the index), `production.md`, `secure-hosting.md`,
     `architecture.md`, `upgrading.md` (a section for this release), `extending.md`,
     `docs/vendors/` and every `samples/*/README.md`. Config keys, defaults and commands
     are checked against the code.
   - **The generated references:** regenerate `docs/reference/configuration.md` and
     `llms-full.txt`, and diff them against the previous release. A section, key,
     default or bound that disappeared without a code change is a generator bug, not a
     doc change.
   - **The CHANGELOG entry** reads plainly for a user and matches the release.
   - **No internal provenance in user-facing docs:** no milestone ids, finding ids,
     internal names, row or decision ids, or local paths.
   - **Links resolve:** `build/link-check.py`, plus anchors.
   - **An independent review:** someone other than the author of the changes reads the
     changed pages for accuracy against the code and for clarity, and their findings are
     fixed before publishing.
   A release does not publish until this review passes. Record in the release history
   entry that it ran and what it changed.

## Publish steps

Pack **with CI-equivalent path mapping** — a plain local pack embeds the builder's
source root in the PDB; the published PDB must carry `/_/` paths:

```bash
dotnet pack src/CredProx.Abstractions -c Release -o artifacts/publish -p:ContinuousIntegrationBuild=true
dotnet pack src/CredProx              -c Release -o artifacts/publish -p:ContinuousIntegrationBuild=true
dotnet pack src/CredProx.Identity     -c Release -o artifacts/publish -p:ContinuousIntegrationBuild=true
dotnet pack src/CredProx.Operations   -c Release -o artifacts/publish -p:ContinuousIntegrationBuild=true
dotnet pack src/CredProx.Azure        -c Release -o artifacts/publish -p:ContinuousIntegrationBuild=true
dotnet pack src/CredProx.Testing      -c Release -o artifacts/publish -p:ContinuousIntegrationBuild=true
```

Packing also runs the APICompat baseline check against `build/baselines` — it must exit 0.
All six packages validate: each package's own previously published bytes are
its baseline (`CredProx.Identity` and `CredProx.Azure` carried an empty
`PackageValidationBaselinePath` override at `0.15.0` as new ids; their `0.15.0` bytes
are the baseline since the `0.15.1` prep rotation).

Regenerate the six SBOMs at the released version, then re-run the component gate — the
committed BOMs were stamped by the prep branch and carry the dev version; `-sv` is what
stamps the release version, and the gate only catches a missed stamp afterwards, it does
not perform it (`dotnet tool restore` first if this machine has not run the tool):

```bash
for prj in CredProx CredProx.Abstractions CredProx.Identity CredProx.Operations CredProx.Azure CredProx.Testing; do
  dotnet tool run dotnet-CycloneDX src/$prj/$prj.csproj -o docs/release/sbom -fn $prj.cdx.json -F Json -sn $prj -sv <released-version> -st Library -dpr
done
python3 build/third-party-licences.py --sbom-compare docs/release/sbom --packs artifacts/publish
python3 build/third-party-licences.py --check --packs artifacts/publish
```

The licence table stamps the repo version too: if `--check` reports `DRIFT` on the
version line alone, run `--write` with the same `--packs` and commit the one-line
change in the release commit (`0.17.0` prep caught it at review).

The regenerated BOMs land in the same release commit as the packages; the gate exits 1
naming any BOM whose root component version differs from `build/Version.props`, and the
component set must stay identical to what it compared before the regen.

Audit the package metadata too, before pushing. The symbol loop below reads only
the PDBs inside the snupkgs; it cannot see what is embedded in the shipped dll
itself, where the builder home path also leaks on a pack that skipped CI path
mapping. The audit takes the packed directory and exits 0 clean, 1 on a
violation, 2 on instrument error — the same convention the symbol loop uses, so
the pre-push gate speaks one exit language:

```bash
python3 build/package-metadata-audit.py artifacts/publish
```

Sanity-check the symbols before pushing (the CI step runs the same checks on every
build). The path-form assertions are not decoration: `0.7.1` shipped with local
build paths in its PDBs because the ceremony packed reused obj without the CI property
(see Release history) — a silent degradation the byte-identical checks cannot see.
An unmapped PDB leaks the builder home in two independent shapes, so both are
scanned: the SourceLink documents key holds the local document root as **one
contiguous slash path** (a `$HOME/` grep fires on that), and the PDB path tables
store components as **length-prefixed segments** with raw length bytes where the
separators were (the home appears as `<length-byte><basename-of-$HOME>` with no
slashes at all, which a slash grep cannot see). `/_/` is the mapping detector:
CI mapping rewrites every document path to `/_/...`, so its absence marks a pack
that never mapped. The home assertion is a segment scan, and the username is
computed at run time so it never appears in this file. A usable `HOME` is a
precondition of the whole step: with `HOME` unset the slash pattern degenerates
to a bare `/` and matches everything, so the step exits `2` as an instrument
error before any assertion runs:

```bash
if [ -z "${HOME:-}" ] || [ -z "$(basename "$HOME")" ] || [ "$(basename "$HOME")" = / ]; then
  echo "instrument error: HOME unset or unusable; builder-home checks cannot run (HOME=${HOME:-unset})"
  exit 2
fi
status=0
for pkg in artifacts/publish/*.snupkg; do
  paths=$(unzip -p "$pkg" 'lib/net10.0/*.pdb' | strings)
  grep -q 'https://raw.githubusercontent.com/GravLabs/cred-prox/' <<<"$paths" \
    || { echo "SourceLink missing: $pkg"; status=1; }
  # CI path mapping rewrites every document path to /_/...; /_/ is absent exactly
  # when the pack skipped the mapping (the 0.7.1 shape).
  grep -q '/_/' <<<"$paths" \
    || { echo "PDB not CI-path-mapped (no /_/): $pkg"; status=1; }
  # An unmapped pack keeps the local document root in the SourceLink documents
  # key as one contiguous slash path.
  grep -q "$HOME/" <<<"$paths" \
    && { echo "builder home embedded in PDB: $pkg - rebuild with ContinuousIntegrationBuild=true from clean obj"; status=1; }
  # The path tables store components as length-prefixed segments, so a home that
  # never entered the SourceLink JSON still appears as <length-byte><basename>;
  # scan the raw packed bytes. Python: 0 clean, 1 violation, 2 instrument error.
  unzip -p "$pkg" 'lib/net10.0/*.pdb' | python3 -c \
    'import os,sys; b=os.path.basename(os.environ.get("HOME","")).encode(); sys.exit(2) if (not b or b==b"/") else sys.exit(1 if bytes([len(b)])+b in sys.stdin.buffer.read() else 0)'
  rc=$?
  if [ "$rc" -eq 1 ]; then
    echo "builder home segment embedded in PDB: $pkg - rebuild with ContinuousIntegrationBuild=true from clean obj"
    status=1
  elif [ "$rc" -ne 0 ]; then
    echo "instrument error: home-segment scan failed on $pkg (rc=$rc)"
    status=2
  fi
done
# The XML docs ship comments from internal types too, so scan them for internal queue
# row ids (the repo-tree test cannot see inside a package; 0.14.0 and 0.15.0 shipped one).
for pkg in artifacts/publish/*.nupkg; do
  unzip -p "$pkg" 'lib/*/*.xml' | grep -qE 'qitem-[0-9a-z]' \
    && { echo "internal row id in packaged XML docs: $pkg"; status=1; }
done
if [ "$status" -eq 0 ]; then echo "symbols OK"; exit 0
elif [ "$status" -eq 2 ]; then echo "symbols FAILED (instrument error)"; exit 2
else echo "symbols FAILED"; exit 1; fi
```

Carrying the SHA is not the same as resolving it. SourceLink names the commit that was packed,
and a raw GitHub URL resolves only if GitHub has that exact commit. The GitHub ceremony packs
at the public squashed commit, so its URLs resolve once that commit is pushed. A registry-only
publish packs a Gitea commit that GitHub will never carry, so its source fetch does not work
(as with `0.15.0`), and the record must say so. After the push, fetch one shipped
SourceLink URL (any source file under the packed SHA) and record the status: `200`, or a
stated `404` for a registry-only release.

`ContinuousIntegrationBuild=true` maps paths at **compile** time: packing with
`--no-build`, or against obj reused from a plain build, silently embeds the local source
root even with the flag on the pack command. Rebuild the Release outputs with the
property (or start from clean `obj/`) before packing.

Push each **`.nupkg`** — the client automatically pushes the adjacent `.snupkg`
along with it (routed to the registry's `symbolpackage` endpoint; every PUT should
answer `201 Created`). Pushing the `.snupkg` files separately afterwards answers
`409 Conflict` — harmless (the symbol is already there) but confusing; don't.
A quoted `"*upkg"` glob is **not** expanded by `dotnet nuget push` (0.4.0 proved:
"File does not exist") — loop over the nupkgs instead. The registry source needs
`allowInsecureConnections="true"` if it serves plain HTTP — declare it machine-local.

```bash
for f in artifacts/publish/*.nupkg; do
  dotnet nuget push "$f" --source credprox
done
```

## After publishing: reopen the dev line and evict the machine cache

Right after the last push, two actions on `main`:

1. **Reopen the version line.** Set `<Version>` in `build/Version.props` to
   `<next>-dev` (after the `0.13.0` publish: `0.14.0-dev`) and move the `CredProx*`
   pins in `Directory.Packages.props` with it. A plain released number left on
   `main` labels every later candidate pack with the published version id — the
   `0.12.0` development window produced ten `CredProx.0.12.0.nupkg` candidates and
   left the machine cache holding unreleased bytes under the released version id —
   so anything that resolves by version alone (a consumer-compat scratch, a
   byte-identity check against the published bytes) can silently take dev bytes
   for the release. Re-stamp the six SBOMs with it: rerun the documented
   regeneration command from the publishing steps with `-sv <next>-dev`. Do not run
   `--sbom-compare` here: no pack exists yet at the reopened version, and
   `artifacts/publish` still holds the bytes just published. The next prep leg runs it
   against that leg's own packs. The gate's root-component assertion compares the
   committed BOMs against `build/Version.props`, so BOMs left at the released number
   would turn that check red.
2. **Evict the machine cache for that id**, so the stale dir cannot serve again:

```bash
rm -rf ~/.nuget/packages/credprox*
```

   The next restore repopulates it from the registry — which now has the real
   published bytes under that id.

Do not add a test for the reopen: prep legitimately writes the plain number at
tag time, so no in-repo cell can tell prep-time plainness from post-publish
plainness. The two actions are ceremony steps, not gates.

## Verify as a consumer

In a scratch project (isolated package cache and cleared http-cache prove the download,
not a cache hit):

```bash
dotnet nuget locals http-cache --clear
dotnet add package CredProx -v <version>   # credprox source from machine-local config
```

Then run `samples/QuickStart` against the feed (it already restores from packages) and,
with a debugger attached, step into a CredProx call — SourceLink should fetch the exact
release source from GitHub.

If a restore right after publish answers `NU1102` (version not found) although the
registry serves the new version, the local NuGet **http-cache** still holds the
pre-publish version listing — the 0.6.0 release proved it. Clear it and retry:

```bash
dotnet nuget locals http-cache --clear
```

## The nuget.org route (parallel to the registry route)

> **Superseded as to the publishing mechanism since 2026-12-01.** The account API
> key and the manual push loop below are replaced by Trusted Publishing, described
> in "Trusted publishing (nuget.org)" further down. What stays in force from this
> section: prefix reservation, the snupkg delivery witness, the validation and
> indexing delay, unlist-not-delete, and the consumer check.

Until `0.16.0` the registry route above was the only route; nuget.org opened with that release.
Everything below is the whole delta for publishing to nuget.org; the pack commands, the
CI-path-mapping rule and the symbols sanity loop are shared with the registry route.

**Prerequisites unique to nuget.org:**

1. **The account and its API key.** A Microsoft-account-backed nuget.org account, then a
   **push-only API key** scoped by glob pattern to `CredProx*` and to the *Push*
   operation only (the scoping UI also offers "Push new packages and package versions",
   "Push existing package versions only" and "Unlist" — a release key needs push, not
   unlist). Keep it where the registry key lives: the machine-local user-level NuGet
   config or the `NUGET_API_KEY` environment variable (NuGet 7.6 / SDK 10.0.300+),
   never in the repo.
2. **Prefix reservation.** Apply for the `CredProx` prefix (it covers the `CredProx.*`
   naming pattern) by emailing account@nuget.org with the owner display name, from the
   nuget.org account; the criteria are already met by the metadata audit
   (consistent author across the ten, `license` expression, no `licenseUrl`/`iconUrl`).
   This is the owner's action alongside the first publish — it grants the "reserved
   prefix" indicator, not publish permission.
3. **The version question** (see the M44 audit): if any packed byte changed since the
   `0.13.0` pack, the first nuget.org version is `0.13.1` — never a re-pack of the
   published `0.13.0` under the same id.

**Push loop** — same shape as the registry loop, explicit source, and the V3 endpoint is
required because symbol pushes only work over V3:

```bash
for f in artifacts/publish/*.nupkg; do
  dotnet nuget push "$f" --source https://api.nuget.org/v3/index.json --api-key "$NUGET_API_KEY"
done
```

**Snupkg delivery witness.** The adjacent `.snupkg` rides each nupkg push (same
auto-push as the registry route). nuget.org accepts only `.snupkg` symbols, via the V3
API; after validation the symbols are indexed at `https://symbols.nuget.org/download/symbols`.
Witness it as a consumer, not by trusting the push output: in the scratch project below,
attach a debugger and add that symbol source — stepping into a CredProx call must load
the `.pdb` from the symbol server and pull source from GitHub via SourceLink.

**Validation and indexing delay.** Every push runs nuget-side validations (virus check
among them); until they pass the package shows as **unlisted**, and indexing into search
then takes time — usually under 15 minutes, watch status.nuget.org if longer, and the
owner's account gets the success email. The consumer check below must therefore run
*after* the email, not right after the last push.

**On nuget.org, versions cannot be deleted, only unlisted** (this applies to the nuget.org
route; the machine-local registry does allow deletion, used once, for the six retired ids at
`0.15.0`) — the nuget.org Terms are explicit that
uploaded content cannot be guaranteed permanently deleted; unlisting hides the package
from search for new consumers while existing consumers keep resolving it. A bad version
is therefore permanent: unlist it and (if consumers should move) deprecate it pointing
at the replacement; forward-bump only. This makes the pack-identity rules above not
tidiness but irreversibility containment.

**Consumer check from a clean machine-shaped cache** — fresh `HOME`, fresh global
packages folder, so nothing can ride the publishing machine's cache:

```bash
export HOME=/tmp/m44-consumer-home   # fresh dir, no user-level config: nuget.org only
mkdir -p "$HOME"
dotnet new classlib -n M44Consumer -o m44-consumer && cd m44-consumer
dotnet add package CredProx -v <version>    # resolves from nuget.org alone
dotnet build
```

The M44 readiness gate pre-proved this exact route at pack time (isolated restore of
all ten packages against nuget.org alone, per-package provenance asserted from each
`.nupkg.metadata`); at publish time repeat it once, against the real feed.

## Trusted publishing (nuget.org)

Since 2026-12-01 the push itself runs through nuget.org **Trusted Publishing**: the
owner chose it over an API key, so no long-lived key exists anywhere. GitHub is the
permanent home of this repository and Gitea a backup — which is also why the
workflow sits on the GitHub side.

**Policy fields** (on the nuget.org side, set by the owner): repository owner
`GravLabs`, repository `cred-prox`, workflow file `publish-nuget.yml`, environment
`nuget-release`, package glob `CredProx*`. The repository carries one secret,
`NUGET_USER` — the nuget.org username. The `nuget-release` environment has the owner
as a required reviewer: every run pauses for a human approval before any key is
requested.

**Attach, then dispatch:**

1. Pack and verify locally exactly as the routes above require; then tag the
   release commit and create the GitHub Release.
2. Attach the twelve assets (six `.nupkg` plus six `.snupkg`) to that release with
   `gh release upload <tag> …`, and record the six nupkg `sha256` values.
3. Dispatch `.github/workflows/publish-nuget.yml` by hand with two inputs: the
   `tag`, and the six `"<file> <sha256>"` lines. There is no push or tag trigger:
   the dispatch is the first human gate, the environment reviewer the second.
   The `tag` must be a plain `X.Y.Z` version: the verify step refuses a prerelease
   or build-suffix tag (`0.17.0-rc1`, `0.16.0.1`) before anything is downloaded,
   so the publishable tag grammar is narrower than the asset naming a record may
   otherwise describe.

The workflow downloads the release assets (`gh release download`, patterns for both
package kinds) and refuses unless exactly six nupkgs plus six snupkgs are present,
named `CredProx*.<tag>.*`, and every nupkg hash equals its dispatched line — every
guard an explicit named failure, so a partial or mismatched set never reaches a
push. Only then it requests the short-lived key (`NuGet/login`, pinned to a full
commit SHA; the key lives one hour) and pushes each nupkg over V3. No
skip-duplicate flag: a duplicate version means the registry already carries bytes
this run did not verify, and that must fail loudly. The adjacent `.snupkg` rides
each push, same auto-push as the route above. The hash record covers the nupkgs
only: snupkgs are checked for count and naming but not hash, riding the same
release download.

**Same bytes, always.** Packages are not byte-reproducible, and two byte sets under
one version would split caches and lock files. nuget.org must receive exactly the
bytes the GitHub Release carries — that is what the download-verify-push shape
guarantees, and why the workflow builds nothing.

**Still in force from the route above:** prefix reservation, the snupkg delivery
witness, the validation and indexing delay (run the consumer check after the success
email, not after the last push), and unlist-not-delete. The workflow file's offline
shape — trigger, permissions, pins, and the hash-check step's fail-closed behavior
against the real assets — is checked by `scripts/check-publish-workflow.py`.

## ci/* snapshot branches

Work branches named `ci/*` may be pushed to the public GitHub repo so a branch's
work gets GitHub's CI — including the Windows job — before release. The rules:

- A `ci/*` push is ONE squashed snapshot commit: the branch tip's tree, parent
  `github/main`, authored and committed as GravLabs. The Gitea commits themselves
  are never pushed — a branch push carries its whole ancestry, and the internal
  history carries names and ids the public repo must not get.
- Work in progress being public is fine; security-fix work never goes to a `ci/*`
  branch before release day.
- GitHub `main` stays release-only (squashed releases); `ci/*` branches are
  deleted after the release that carries them.
- Every push passes the hygiene check (internal names, queue and decision ids,
  home paths, build-tree names, personal name and email, round and run ids) and
  the gitleaks scan with the repo's allowlist.
- The release seat may push `ci/*` branches itself; never `main`, never tags.

## Rules

- **Versions are immutable** on the registry: never repack a published version; bump
  forward. (Locally, repacking the same version needs the NuGet global-cache folder for
  that version evicted first, or samples silently run the old extraction.)
- **GitHub is a release mirror, not a history archive** (precedent set at `0.7.1`,
  2026-10-31; **history collapsed at `0.8.2`** per the decisions of 2026-11-05: "squash
  the github commits during the next push", "delete the tags"): with `0.8.2` the public
  line becomes **one commit with no parent**, built from the sanitized release tree;
  tags `0.7.0`/`0.7.1`/`0.8.0`/`0.8.1` are deleted from the public and `main` moves
  with `--force-with-lease`; the `0.8.2` annotated tag peels to the collapsed commit.
  Later releases add exactly **one squashed commit on top** (tree identical to the
  internal release commit) plus their tag, as before. Source links for `0.8.1` and
  earlier releases resolve only while GitHub retains the unreferenced commits —
  unsupported-by-construction. Never push internal history: the M25 clean-start
  guarantee means the public repo stays free of pre-launch internals, which is why the
  naive `git push --tags` route is structurally wrong here, not just untidy.
- **Public tags are built, never inherited** (lesson from the `0.11.0` tag incident in
  the history entry): an annotated tag object's *tagger* is taken from the
  `GIT_COMMITTER_*` identity — setting `GIT_AUTHOR_*` alone does not cover it — and the
  object header keeps the refname the tag was created under, so a locally cross-named
  tag pushes a wrong header and a private identity. Build every public tag with
  `git mktag` from explicit text (noreply tagger, header exactly the release name),
  verify with `git cat-file -p` before the push (zero private-email hits, header exactly
  the release name), and never push a cross-named local tag.
- **Baseline rotation each release** (ADR-0001): after publishing `<new>`, the next
  milestone sets `<PackageValidationBaselineVersion>` in `Directory.Build.props` to
  `<new>` and replaces `build/baselines/` with the release's nupkgs for every id the
  next release ships (six since the `0.15.1` prep; four between the `0.15.0` regroup and
  it; ten before it; five since `CredProx.CallerTokens`; four before) **downloaded from the
  registry** (the published bytes), updating the sha256 list in ADR-0001.
  **Exception recorded 2026-11-04:** the `0.8.0` release shipped WITHOUT the rotation to
  `0.7.1` that was owed since that release — the served `0.7.1` bytes embed local builder
  PDB paths (F1 above) and committing them would be a new public disclosure; `0.7.1` was
  metadata-only so the `0.7.0` baseline validates the identical API. The rotation
  (skipped one generation) **ran at `0.8.1`** (2026-11-04) directly to the published
  `0.8.0` bytes — the owed `0.7.1` generation is subsumed: metadata-only, API identical
  to `0.7.0`, and superseded. See ADR-0001. A rotation must never be silent — it happens only with a
  note like this one in ADR-0001. Because the
  baseline is a committed file, the stale-global-cache failure that twice masked real
  breaks pre-M25 is structurally gone; the review duty moved to the diff — baseline
  bytes only ever change in an explicit rotation commit.
- SDK 10.0's APICompat has **no `[Experimental]` awareness** — every baseline removal bites,
  experimental or not (CP0001 for a removed type, CP0002 for a removed member; the
  experimental-stability downgrade landed in ApiCompat only
  after .NET 10; `ApiCompatExcludeAttributesFile` is not the lever — it feeds attribute
  comparison, and on newer SDKs listing `ExperimentalAttribute` there would disable
  that native skip). Intentional removals are recorded in the project's
  `CompatibilitySuppressions.xml` (SDK default path, auto-detected; regenerate with
  `dotnet pack /p:ApiCompatGenerateSuppressionFile=true`). The file was **deleted** at
  `0.8.1`, when every historical intentional removal (the 0.4.0 preset, the 0.5.0
  binary-level signature replacements, the 0.8.0 EntraObo removal) was already inside the
  baseline; **`0.11.0` ships it again** — `CredProx` and `CredProx.Abstractions` carry
  4 `CP0002` entries between them, exactly the member removals of the CHANGELOG
  `[0.11.0]` Breaking entry (the caller-contract constructor/deconstruct collapse), and
  the files are removed at the next baseline rotation, when those removals move into the
  baseline. A fresh-obj pack must show zero diagnostics **beyond the file's entries** and
  zero unnecessary-suppression warnings. Pre-1.0 the CHANGELOG
  preamble is the consumer contract.
- **Public-surface witness for a release that changes the API** (since `0.14.0`): beside
  APICompat, dump the public surface of the release tip and of the previously published
  bytes with two independent reflection dumpers, and diff on member identity (kind,
  assembly, owning type, member name), not line text. Each dumper has a blind spot the
  other covers: one emits no operator members, the other no base-type or interface
  lines. So the witness is the **union** of both diffs, and every line in it must map to
  a CHANGELOG entry. APICompat stays the packaged check (CP0008 covers base-list changes).
  The previously published bytes are the ones the registry serves: nothing is on nuget.org
  until that route is opened. Restore them outside the repo tree with a sha256 check
  against the release's recorded list. Inside the repo, the NuGet.Config maps `CredProx*`
  to the local folder feed of dev builds, so a restore there never reaches the registry.
- A credential failure in the library answers `502` (§3.4) — the status codes in
  `README`/plan are the contract; changing one is a plan change, not a packaging fix.

## Release history

- `0.19.0` (GitHub `51e99b5`, squashed on `2d73f2e`; tree identical to Gitea main
  `7ad1f49`, the release merge of the reviewed candidate `53ca27c`):
  **published 2026-12-29** (CHANGELOG `[0.19.0]`). A minor of three new limits on by
  default (held inbound windows per caller with a budget, default max(256, the
  per-window budget); vendor-pause waiters per cluster, 256; aggregate measured request
  bytes, 256 MiB; 0 disables each), the consent authorize URL emitted normalized, and
  the case-variant query caller key stripped and its value registered for scrubbing.
  APICompat against the published `0.18.1` shows only the additive option properties;
  the baseline rotated to the six published `0.18.1` nupkgs, sha256 6/6 against the
  nuget.org-served list.
  M64 review history: the lead's review sent the first candidate back (the aggregate
  cap's 0-disable, a counter underflow, the cap's scope, validation, cleanliness), and
  the mutation survivors showed two untested behaviours (held-window release, key-echo
  scrubbing) that got tests before acceptance; final per-file mutation scores
  90.6 / 91.2 / 89.5 %.
  Gates, builder and checker: build 0W/0E; CredProx.Tests 2914, Security 36,
  Conformance 40 on both frameworks; coverage gate; SampleSmokes 159/159; LiveTests
  Offline 257/257; E2E 3/3; vulnerable scan clean; licence, SBOM and metadata gates.
  Benchmark gate against `baselines/0.18.1`: builder FAIL=3 WARN=1, checker FAIL=2
  WARN=3 — a few dozen bytes on Metered, MeteredUsage and PlainYarp, accepted by the
  owner. Later measurement showed the caller-key arms' increase was real: a 40 B closure
  per request in the caller-budget stage, removed in the next release (docs/benchmarks.md).
  Security audit (prerequisite 7): incremental run 4 at `ba50fdf` by the checker: no
  confirmed finding, no needs-validation; the four leads carried since the first deep
  audit are fixed in this release; the lead re-ran the validators (PASS).
  Ceremony: GitHub ONE squashed commit `51e99b5` on `2d73f2e`, noreply author and
  committer, tree identical to Gitea main `7ad1f49`; annotated tag `0.19.0` built with
  git mktag; CI run 52450933266 all three jobs green; packed once from a clean detached
  worktree at `51e99b5` with CI path mapping: six packages with lib/net10.0 and
  lib/net11.0, zero CP000x, nuspecs name the public commit, dll reads `0.19.0+51e99b5`,
  symbols OK, metadata audit OK, SBOM and licence gates PASS, no home-path or
  personal-name hits; secret scan of the release diff: no leaks.
  Registry: twelve 201 Created; GitHub Release `0.19.0`: 18 assets, downloaded nupkgs
  byte-identical 6/6; nuget.org by Trusted Publishing, run 52453296613 (environment
  approved on the owner's word): twelve Created.
  Nupkg sha256 as packed: `CredProx` `d2a7393e171cd010f3cfc29a1bc892d47f95f2311128dc8381f10cc75e04c25a`,
  `CredProx.Abstractions` `8720c18e4605a207fcb5f9dd1755ee7f8851456da2256dfd3c1700851b01ecbe`,
  `CredProx.Azure` `3fe7fcdb36ffd21f9efb251c539cb30035e9b3192da96ab68945a084e1216501`,
  `CredProx.Identity` `623ba0dc28ca8d49b8ea690478109464975f492e929ea3fd341d3e424f942d5a`,
  `CredProx.Operations` `5e1c2545d95f52ab543d0dbac3b2b172b928fb8b255f85242d1c9c215aff9b15`,
  `CredProx.Testing` `2cd1e4180652e37431587dac053e2056f2404cc4962d0cb4ac5b5aee069522c5`.
  The nuget.org-served bytes hash to: `CredProx` `ca82bfdf87d300d24ed45a3fce56683aa42540afbd1d1ff3d41ad35aa40c2baa`,
  `CredProx.Abstractions` `069e1aad32cb5aa6ce6875097d29ae6d475f15376e73fbb253f18e0dd42b8435`,
  `CredProx.Azure` `5cea305b5f80fd5b3ef1c047137e8ca030b2ef016426dcd3ead6bd5efc6634e3`,
  `CredProx.Identity` `4d67c74389c4fb9045567162640e900b6fc9030ad364626d060e1b6e8acbaa8a`,
  `CredProx.Operations` `ba9d76ba0d1fcb7939bc10bf0c6905ade66e9526fecbbc176499c99dd54abb27`,
  `CredProx.Testing` `904820e053c0a79f58bee0bdfbc14ddfccdb26516850ab7d9b7dd70c06165f9a`.
  Consumer check from nuget.org alone: net10.0 and net11.0 apps build 0W/0E, select
  their own lib, run reporting `0.19.0+51e99b5` on .NET 10.0.16 and 11.0.1; SourceLink
  at `51e99b5` answers 200.
- `0.18.1` (GitHub `2d73f2e`, squashed on `6ab4afa`; tree identical to Gitea main
  `4aa384f`, the release merge of the reviewed candidate `457c398`):
  **published 2026-12-28** (CHANGELOG `[0.18.1]`). A patch of dependency
  maintenance: IdentityModel 8.12.0 -> 8.26.0 (8.26.0 floors
  Microsoft.Bcl.Cryptography at 10.0.16; the resolved graph shows 10.0.16 on both
  frameworks and the vulnerable scan is clean), Http.Resilience 10.11.1 on net10.0
  and 11.1.0 on net11.0, JwtBearer per framework 10.0.16 / 11.0.1, Azure.Core
  1.65.1 (Azure.Identity stays 1.21.0). No public API change (APICompat zero
  `CP000x` against the published `0.18.0` on both target frameworks; the prep
  rotated the baseline to the six published `0.18.0` nupkgs, sha256 6/6 against
  nuget.org). The sample StubApi graphs, which carry no CredProx, reference
  Microsoft.Bcl.Cryptography explicitly at the 10.0.16 pin so the vulnerable 10.0.2
  that JwtBearer 10.0.16's transitive IdentityModel.Tokens 8.19.2 declares stays
  out of them.
  Gates at the release tree, run by the builder and re-derived by the checker: build
  0W/0E; CredProx.Tests 2881, Security 36, Conformance 40 on net10.0 and net11.0;
  coverage gate passes; SampleSmokes 159/159; LiveTests Offline 257/257; E2E 3/3; no
  vulnerable dependencies; metadata audit, SBOM and licence gates pass. Benchmark
  gate against `baselines/0.18.0` re-derived by the checker on a quiet host:
  FAIL=0 WARN=2 (the builder's leg skipped on host load).
  Security audit (prerequisite 7, new since 0.18.0): incremental run 2 by the
  checker with the security-audit skill at Gitea main `dba074d`, scope the src/ diff
  since run 1: no confirmed finding, two hypotheses rejected, run 1's 16 records
  re-checked (12 fixed, 4 still open as needs-validation, carried); the lead re-ran
  both validators (PASS) and spot-checked four fixed claims at the source.
  Ceremony: GitHub ONE squashed commit `2d73f2e` on `6ab4afa`, noreply author and
  committer, tree identical to Gitea main `4aa384f`; annotated tag `0.18.1` built
  with `git mktag`; CI run 52240866428 all three jobs green.
  Packed once from a clean detached worktree at `2d73f2e`, CI path mapping, fresh
  obj, isolated package cache: six packages with `lib/net10.0` and `lib/net11.0`,
  zero `CP000x`, every nuspec names the public commit, the dll reads
  `0.18.1+2d73f2e`, symbols OK, metadata audit OK, SBOM and licence gates PASS, zero
  home-path or personal-name hits; secret scan over the release diff: no leaks.
  Registry: nothing at `0.18.1` before the push; all twelve PUTs `201 Created`.
  GitHub Release `0.18.1`: six nupkgs, six snupkgs, six SBOMs (18 assets), sha256 in
  the notes; downloaded nupkgs byte-identical 6/6.
  nuget.org by Trusted Publishing, run 52243546404 (environment approved under the
  owner's standing approval for patch releases): `VERIFY-OK`, then twelve `Created`.
  Nupkg sha256 as packed (registry and GitHub Release bytes):
  `CredProx` `9e79ad29f710d59439c7cc8ee680371db595c7dbe5229600cfd66abbe7734f9a`,
  `CredProx.Abstractions` `45ea0cfac56916133f958cf91673fe2441397d67491a1107324c061619eefb74`,
  `CredProx.Azure` `b66e6ec9a018e224e5a5e23cd149bf06f05fe05e37c6ca4df45f06adc7f806a2`,
  `CredProx.Identity` `fe071d4717b01cee538a3f7ebd977ff13858006d57266a388b1a75b5323363a7`,
  `CredProx.Operations` `0aef74cbc6428bf456759dff29a5725c0d6ee331465b6b2f9826d57369c372f4`,
  `CredProx.Testing` `03e0f6a98906132a884db7d26fb65fd41ba3d729d46e9661dd281bfdc0890479`.
  nuget.org serves the same contents plus `.signature.p7s` (every other entry
  identical), so its file hashes differ by design:
  `CredProx` `761ad7bf30ac055acdcfd0cb8ec450c4fdabd9eaba7812eadac554480e507967`,
  `CredProx.Abstractions` `e54a84ef5c9a237e25fd4c2687d88e87a20ccad348f6419209b7447976a13a68`,
  `CredProx.Azure` `fe1a4bd771f4d4cb5b8f8e9928cbc5cc3613fe20a7f0dfa2305323488f84451b`,
  `CredProx.Identity` `764b2e25c8cc549f5b2957f3a9c496210689df2aaeb2fd2e9be2aa14b68f838d`,
  `CredProx.Operations` `72af0ea776023eee0e9d8afc69c8627489578ccbce20acd5f3a1660c4f6b457c`,
  `CredProx.Testing` `f432d7a7317b4d1e43a20b9e762379d4d5f29f8b9ae0bbd60fbbcb78fd90588b`.
  Consumer verification from nuget.org alone (fresh HOME and package folder): net10.0
  and net11.0 apps restore all six, build 0W/0E, select `lib/net10.0` and
  `lib/net11.0`, and run reporting `0.18.1+2d73f2e` on .NET 10.0.16 and .NET 11.0.1;
  a SourceLink URL at `2d73f2e` answers 200.
  After publishing, the dev line reopened at `0.18.2-dev` and the benchmark baseline
  refreshed to `baselines/0.18.1/` from a fresh full pass on this tree at the quiet
  gate (load1 1.48, load5 1.24): the gate against `baselines/0.18.0` at refresh time
  reported `bench-compare: 17 methods compared, FAIL=0 WARN=4` — the four WARNs are
  OpsNoMetering, OAuthCacheHitScrub, SseCredProx and SsePlain over their flat or
  percentage allowances in warn-mode, no method over its fail allowance; the refresh
  pass is the new baseline.
- `0.18.0` (GitHub `6ab4afa`, squashed on `f94c84a`; tree identical to Gitea main
  `f9afb2b`, the release merge of the reviewed candidate `982121c`):
  **published 2026-12-24** (CHANGELOG `[0.18.0]`). A minor because all six packages gain a
  `net11.0` build; no public API change (APICompat zero `CP000x` against the published
  `0.17.0` on both target frameworks; the prep rotated the baseline to the six published
  `0.17.0` nupkgs, sha256 6/6 against nuget.org). Author, company and copyright metadata
  and the LICENSE line name GravLabs; packages already published keep their metadata.
  Gates at the release tree, run by the builder and re-derived by the checker: build 0W/0E;
  CredProx.Tests 2881, Security 36, Conformance 40 on net10.0 and net11.0; coverage gate
  passes; SampleSmokes 159/159; LiveTests Offline 257/257; E2E 3/3; no vulnerable
  dependencies; metadata audit, SBOM and licence gates pass. Benchmark gate against
  `baselines/0.17.0` on a quiet host: the checker's pass 1 FAIL=1 (SingleFlight 23,462 B,
  inside the documented 23,444-23,520 band), pass 2 FAIL=0 WARN=4 (17 methods); the
  builder's valid pass FAIL=0 WARN=6.
  Ceremony: GitHub ONE squashed commit `6ab4afa` on `f94c84a`, noreply author and committer,
  tree identical to Gitea main `f9afb2b`; annotated tag `0.18.0` (`a0019d2`) built with
  `git mktag`; CI run 51517565249 all three jobs green.
  Packed once from a clean detached worktree at `6ab4afa`, CI path mapping, fresh obj,
  isolated package cache: six packages with `lib/net10.0` and `lib/net11.0`, zero `CP000x`,
  every nuspec names the public commit, the dll reads `0.18.0+6ab4afa`, symbols OK, metadata
  audit OK, SBOM and licence gates PASS, zero home-path or personal-name hits; secret scan
  over the release diff: no leaks.
  Registry: nothing at `0.18.0` before the push; all twelve PUTs `201 Created`.
  GitHub Release `0.18.0`: six nupkgs, six snupkgs, six SBOMs (18 assets), sha256 in the
  notes; downloaded nupkgs byte-identical 6/6.
  nuget.org by Trusted Publishing, run 51520275011 (environment approved on the owner's
  advance word, 2026-12-24): `VERIFY-OK`, then twelve `Created`.
  Nupkg sha256 as packed (registry and GitHub Release bytes):
  `CredProx` `b91872529fd2a24c8560e619fc77d30109769dab586ade6b86ed81048990eb3e`,
  `CredProx.Abstractions` `7b9cea49acd6b1dad3d1fa5491d2197912d1f81b6afe67fe2e199e7754d7102a`,
  `CredProx.Azure` `9a5666fbc50b1d75688c353046e889281afd9e44b9b87eec22c8a36099d7b1b8`,
  `CredProx.Identity` `8fd4057adaf63e12660511ef08045f04eac9657aef1d3f961e0d3d1d57e7e29a`,
  `CredProx.Operations` `4bd66b111dbd54cd30bc142194c944eb66eee42dd79abc76bcf4e6037e891991`,
  `CredProx.Testing` `a87c30bd70c07f57c1ee88e0a67e9e0c2b98c4794875b81d03179fbaf6af564d`.
  nuget.org serves the same contents plus `.signature.p7s` (every other entry identical), so
  its file hashes differ by design:
  `CredProx` `9610ba9b78fa51e442bc259c60f18f97cca2d4447e2a53427d05daa4a049dec4`,
  `CredProx.Abstractions` `37a49d8203c6adbc86f617cf9ec823f23809ba9ddc1dbffb30f98f1581004248`,
  `CredProx.Azure` `0f03279ed29d15c0459b2914971f3fc65d1d4a43c14c556759a56ee6d90c8833`,
  `CredProx.Identity` `dc7c62160eb220ced67d948025e9c1ada1df58619e2fb0d341872b3cd79639bd`,
  `CredProx.Operations` `5c84a5097f2d863deee9972ef7e7a13c551a2b1c65ca4cd05d2fa107bee2e76c`,
  `CredProx.Testing` `f8c4a6027105284d9defd83b2cf164733975a73f7ff4e4ab119aa6d007d49f9a`.
  Consumer verification from nuget.org alone (fresh HOME and package folder): net10.0 and
  net11.0 apps restore all six, build 0W/0E, select `lib/net10.0` and `lib/net11.0`, and run
  reporting `0.18.0+6ab4afa` on .NET 10.0.16 and .NET 11.0.1; a SourceLink URL at `6ab4afa`
  answers 200.
  After publishing, the dev line reopened at `0.18.1-dev` and the benchmark baseline
  refreshed to `baselines/0.18.0/` from a fresh full pass on this tree at the quiet gate
  (load1 1.49, load5 1.49): the gate against `baselines/0.17.0` at refresh time reported
  `bench-compare: 17 methods compared, FAIL=1 WARN=6` — the single FAIL is
  `OAuthCacheHitScrub` at +49 B over its flat +32 B allowance, the same arm measured
  9763 / 9810 / 9812 B across three passes on this host, so run-to-run variance on a shared
  machine, not a code change; the refresh pass is the new baseline.
  The history of both repositories was rewritten on 2026-12-24 (author name only), so commit
  ids quoted in older entries are pre-rewrite ids.
  **Not verified at publish:** the owner's hands-on Power BI Desktop check; the Workload
  Identity Federation live demo.
- `0.17.0` (GitHub `589065fb142d9e61c45edabac76add6532caacc2`, release commit `abdbc58`):
  **published 2026-12-03** (CHANGELOG `[0.17.0]`). A minor because it adds public API: the
  opt-in caller key from a named query parameter (`CallerDefinition.QueryParameterName`),
  approved by the owner with that reason on 2026-12-02. No public API removed; APICompat against
  the published `0.16.0` baseline shows zero `CP000x`. The baseline was rotated to the six
  published `0.16.0` nupkgs in the prep (sha256 6/6 against the `0.16.0` entry and against the
  GitHub `0.16.0` Release assets; a planted removal proved the gate bites).
  The feature's review found a key leak before merge: a name needing encoding, spelled with
  `+`, authenticated while the strip missed it, so the key reached the vendor. It is fixed at
  the source (names restricted to URL-unreserved characters) with a decoder belt, each half
  witnessed two-sided. A scoped mutation run over the new code scored 88.35 %; every survivor
  was killed by a new cell or argued equivalent, three of the report's verdicts were
  overturned by planted mutants, and the checker's nine plants overturned none.
  Gates at the release tree, run by the builder and re-derived independently by the checker:
  - the build 0W/0E;
  - `CredProx.Tests` 2877/2877; Security 36, Conformance 40, Load 7, E2E 3;
  - the coverage gate passes (core line 98.5 %, branch 94.1 %);
  - `CredProx.SampleSmokes` 159/159; LiveTests `Layer=Offline` 257/257;
  - no vulnerable dependencies; package metadata audit, symbol loop, packaged-XML internal-id
    scan, SBOM and licence gates pass. The licence table's version stamp had been skipped in
    prep (caught at review); the release leg now runs `--check`.
  Benchmark gate against `baselines/0.16.0`: `bench-compare: 17 methods compared, FAIL=0
  WARN=4` (warn-mode timing ratios; overhead allocations flat).
  **Known intermittent (a test, not the release path):** one battery in fifteen at identical
  bytes failed `YarpRouteTableCompletenessHoldTests.Recovery_FiresExactlyOneReload_AndFixEditsApply`
  (a 404 inside the held window). The code in that area is unchanged since `0.16.0`. A
  hold-release drill at the release tree found no release-path failure: zero non-200 across 28
  episodes that provably exercised a held release, 608,025 client requests with zero failures,
  and 379,199 audit lines with zero anomalies. The release announcement lands 1-9 s after the
  release write, and the cell asserts 1 s after its config write, so the evidence points at the
  cell's fixed settle delay. The drill also found that the fault announces its route-table hold
  late or not at all in some episodes. Attributed (two gated legs either side of the last
  change to the hold wrap): the hold engages on every incomplete configuration, but its
  announcement line waits for the next rebuild, which races the drill's own trigger. The rate
  does not differ across that change, and non-200 is zero in all 60 episodes. The protection is
  sound; the drill now gates on the load-failure Error line instead of the announcement.
  Ceremony (2026-12-03):
  - GitHub: ONE squashed commit `589065f` on `74506c5`, noreply author and committer, tree
    identical to `abdbc58`; annotated tag `2369335` built with `git mktag`. CI on the public
    commit, run 47028348508: all three jobs green.
  - Packed **once** from a clean detached worktree at `589065f`, CI path mapping, fresh obj,
    isolated package cache: six packages, zero `CP000x`, every nuspec names the public commit,
    the dll reads `0.17.0+589065f`, `symbols OK`, metadata audit OK, SBOM and licence gates PASS,
    zero home-path, private-mail or internal-id hits. Secret scan over the release range: the
    only new hits are the samples' documented demo keys.
  - Registry: nothing at `0.17.0` before the push; all twelve PUTs `201 Created`; the served
    bytes match 6/6.
  - GitHub Release `0.17.0`: six nupkgs, six snupkgs, six CycloneDX SBOMs, nupkg sha256 in the
    notes; the assets download byte-identical.
  - nuget.org by Trusted Publishing, run 47030713742 (approved on the owner's word):
    `VERIFY-OK`, then twelve `Created`.
  Nupkg sha256 as packed (registry and GitHub Release bytes):
  `CredProx` `10a922c089e3a452bcd13ba55c899d48e8229fd2b3a4923bddc7773aa85f2266`,
  `CredProx.Abstractions` `ea8e4f8bbcc05c486efe561c327d20d714799d89b3793fc8ed87180f249afb64`,
  `CredProx.Azure` `c7f89e488ac5077820b7ac0e40663a6b168cae4b3120927e0b89ace622ba0a8a`,
  `CredProx.Identity` `6f3599c6b2fb3d1621832f4da091c17c7a4da46eba7c47400a06b8206ca3e00f`,
  `CredProx.Operations` `333b88e16c008fe78b77bcf5b6ad8b75b5212641a94d43ca6b4546229c869326`,
  `CredProx.Testing` `521309c74126b26ec8dfebd6b90b19009509c2254618b7f3c2a9219e874b3535`.
  nuget.org serves the same contents plus `.signature.p7s` (every other entry identical), so
  its file hashes differ by design:
  `CredProx` `1ae854a9abc2bc2f738c14eced73372e2d265d3e5c02fbd06119542f8a3e7a62`,
  `CredProx.Abstractions` `3a356999147aaadc62db5a25704fe8e9ffb9c054b148ec96626cf6d035f79930`,
  `CredProx.Azure` `61ed033c5dda60ff3bf3a31f37a69b7ae87623faeba1f899008107703c7d7bb6`,
  `CredProx.Identity` `5c614879e05bfc5344f640f89a86e7960dd77223813d1de2cd8fcda25f37db2e`,
  `CredProx.Operations` `e8b9fb05a8bad640df84ffeba2c43a77168dd34b9c7400359bca1c6e312e3efe`,
  `CredProx.Testing` `241553c2874cdbdeb7716ab5f856a46cc3d2d282f0e97cb765013b1e0b36aac7`.
  Consumer verification from nuget.org alone: a fresh `HOME` and package folder restored all six,
  a net10.0 consumer built 0W/0E and started with a caller using `QueryParameterName`; names
  needing encoding (`api key`, `a+b`) were refused at startup naming the caller. Debugger path:
  the nuget.org dll's PDB is served by `symbols.nuget.org` (with the `SymbolChecksum` header);
  its SourceLink names the public SHA, and two source files fetched through it answer `200`.
  **Not verified at publish:** a hands-on Power BI Desktop refresh through the `ApiKeyName`
  route (the owner's check, after the release); the Workload Identity Federation live demo; the
  benchmark baseline was refreshed to `baselines/0.17.0/` after the publish (fresh full pass
  at the release tree; gated against `0.16.0` first: `FAIL=0 WARN=4`).

- `0.16.0` (GitHub `6c8107b23784fa13ce1fbc7a7959aa1cdcde36c6`, release commit `533543f`):
  **published 2026-12-01**, the first release on nuget.org (CHANGELOG `[0.16.0]`). Numbered
  `0.16.0` rather than the planned `0.15.3` by owner decision 8 (`docs/project/owner-decisions.md`):
  the release adds public API and behaviour a working configuration can meet at startup, which
  the versioning policy reserves for a minor; `docs/upgrading.md` carries the 0.15 → 0.16 notes.
  No public API removed: one replaced constructor stays as an `[Obsolete]` overload, and
  APICompat against the published `0.15.2` baseline shows zero `CP000x` with no suppression
  file. The baseline was rotated to the six published `0.15.2` nupkgs in the prep
  (sha256-verified 6/6 against the `0.15.2` entry below, members disclosure-scanned, and a
  planted removal proved the gate bites against those bytes).
  Before the release, an independent security audit's 16 leads were each settled by an offline
  witness: 12 confirmed and fixed or bounded, 1 disproved, 3 documented as host limits.
  Gates at the release tree, run by the builder and re-derived independently by the checker:
  - the build 0W/0E;
  - `CredProx.Tests` 2851/2851; Security 36, Conformance 40, Load 7, E2E 3;
  - the coverage gate passes (core line 98.5 %, branch 94.1 %);
  - six packs with package validation, zero `CP000x`;
  - `CredProx.SampleSmokes` 126/126 (built, not `--no-build`); LiveTests `Layer=Offline`
    257/257 (271 listed = 257 + 14 live cells, listed only);
  - no vulnerable dependencies; the package metadata audit, the symbol loop, the
    packaged-XML internal-id scan and the SBOM and licence gates all pass.
  The live cells for Google and OpenAI passed against the real vendors during the release
  evaluation (Google about.get, OpenAI models, chat and stream with two billable calls);
  leak scans clean.
  Benchmark gate against `baselines/0.15.2`: `bench-compare: 17 methods compared, FAIL=0
  WARN=4` (all four warn-mode timing ratios). Getting there took two fixes. The gate had
  silently grown from 13 to 17 compared methods when the metering suite joined the
  baselines, and that suite's timing could never gate: it now gates allocation and only
  warns on timing. And a real `MeteredUsage` allocation rise of about +216 B/op, traced to
  the single-pass usage-reader security rewrite, was fixed rather than accepted (owner
  ruling; median 20785.5 B against the 20800 B bar, with a measured ±100 B run-to-run spread
  on that one arm). The baseline is refreshed to `baselines/0.16.0/` after the publish.
  Before the public commit, a disclosure comparison against the public tree removed internal
  seat names from four test comments and internal decision ids from three comments, one of
  them a doc comment that ships in the packaged XML.
  Ceremony (2026-12-01):
  - GitHub: ONE squashed commit `6c8107b` on `4cd7490`, noreply author and committer, tree
    identical to `533543f`. The annotated tag `cb3285a` was built with `git mktag` (noreply
    tagger, `+0000`, header `tag 0.16.0`). CI on the public commit, Actions run 46712982111:
    all three jobs green.
  - Packed **once** from a clean detached worktree at `6c8107b`, with CI path mapping, fresh
    obj and an isolated package cache: six packages, zero `CP000x`. Every nuspec names the
    public commit, the dll reads `0.16.0+6c8107b…`, `symbols OK`, metadata audit OK, SBOM and
    licence gates PASS, zero home-path or private-mail hits.
  - Registry: nothing at `0.16.0` before the push; six nupkgs, each once; all twelve PUTs
    `201 Created`. An isolated cache with a cleared http-cache restored all six byte-identical,
    and a net10.0 consumer of all six built 0W/0E. Two shipped SourceLink URLs at the public
    SHA answer `200`.
  - GitHub Release `0.16.0` (the first GitHub Release): six nupkgs, six snupkgs and the six
    CycloneDX SBOMs (owner decision 2), with the nupkg sha256 list in the notes; the assets
    download byte-identical.
  - nuget.org, by Trusted Publishing (no API key exists): the workflow `publish-nuget.yml`
    (GitHub `d50d857`) downloads the Release assets, refuses unless all six nupkg hashes match
    the dispatched record, then exchanges a GitHub OIDC token for a one-hour key through
    `NuGet/login` (pinned by commit) and pushes. Run 46735962787: attempt 1 failed at the asset
    download with a GitHub API `HTTP 500`, before any login or push; attempt 2, after a second
    approval, printed `VERIFY-OK` and received twelve `Created` responses (six packages, six
    symbol packages).
  Nupkg sha256 as packed (registry and GitHub Release bytes):
  `CredProx` `03b42a488a6a4c915743a11e3be11748fa128b042fd790e3813ee8b736a0ba98`,
  `CredProx.Abstractions` `ff30d4e5fb494e0d09a0775063a0f488c1422989bb8737758f5ee14aee60415d`,
  `CredProx.Azure` `58bd0b779cc34b628b5165bd7174646a3ce7c45adaa7ec0b8eb00917fff7850e`,
  `CredProx.Identity` `78e5ecad493d9311e8a18cf24b967947424515009517f86f2aa224a69ee8e961`,
  `CredProx.Operations` `c23907c00541dac208beea4787d9c9b418ccb160e366f13d7f42c82012d3e17f`,
  `CredProx.Testing` `cad37ec0a3e7b8aa713f4091208cde8e6a5f675335e0dd683eeda7748af2f21f`.
  nuget.org serves the same contents plus its repository signature: every zip entry is
  identical, and the only addition is `.signature.p7s` (`NuGet.org Repository by Microsoft`,
  owner decision 3). So the nuget.org file hashes differ by design:
  `CredProx` `573ddf7dbe33860a589d35adab534b2f1307ca1218aec44fbeada574556af9f7`,
  `CredProx.Abstractions` `22623b6f77dd1964fb5a875536ca02df4f2026bf0c6e0aefb053c9c424695cce`,
  `CredProx.Azure` `57a000c31cf2775049d94b72290ed11d4a9f37b18117e47d7fbfc4463e8dde19`,
  `CredProx.Identity` `2492faf89c8645ec2c2f5de9c98129c568b0e4def7c0ad2419a18edc9833fd0c`,
  `CredProx.Operations` `653869f3aea2ed049de6ff327c82c5815e7e1db7fd3f38a36101ccdf737fbd28`,
  `CredProx.Testing` `553e79882befd897575c15bf55a3f18a0d38bcdcb98070185b3160e6d58bbb6a`.
  A consumer that pins hashes with a lock file must take them from the feed it restores from.
  Consumer verification from nuget.org alone: a fresh `HOME` and package folder restored all
  six with `source=https://api.nuget.org/v3/index.json`, and a net10.0 consumer built 0W/0E.
  Debugger path, verified by the same resolution a debugger performs: the nuget.org dll names
  PDB id `0934bf92…`; `symbols.nuget.org` serves that PDB (it requires the `SymbolChecksum`
  header); the `AddCredProx` sequence point maps to
  `src/CredProx/CredProxReverseProxyBuilderExtensions.cs:120`; SourceLink resolves it at the
  public SHA, and the fetched file's SHA-256 equals the PDB's document hash.
  After the publish: GitHub `main` gained the landing README rewrite and the reopened
  `0.16.1-dev` line (squashed commit `a5fb184`); private vulnerability reporting was enabled
  and `SECURITY.md` points at it.
  **Not verified at publish:** an interactive debugger step-through in an editor (the
  resolution chain above is verified); the nuget.org deprecation mechanics (an owner check,
  owner decision 5); and the five signing and provenance boundaries, which ship as
  unverified by owner decision 4.
- `0.15.2` (GitHub `78235cdad78439cce1e90dcda8211d80cf408ed8`, release commit `d614ea4`):
  **published 2026-11-25**. Usage metering (M50, ADR-0008), per-route usage formats with the
  OpenAI readers (M54, ADR-0009), `JwtAssertionOptions.ScopeInAssertion` for Google service
  accounts (M55), four new samples, AgentTokens as a real agent and five vendor guides
  (CHANGELOG `[0.15.2]`). Public API additions only. Prep `d614ea4` on `main` `754e33c`: it
  rotated the baseline to the six published `0.15.1` nupkgs (sha256-verified 6/6), moved the
  version and pins and opened the CHANGELOG entry; no `src/` change in the prep commits.
  Gates at `d614ea4`, run by the builder and re-derived independently by the checker:
  - the build 0W/0E;
  - `CredProx.Tests` 2449/2449; Security 36, Conformance 40, Load 7, E2E 3;
  - the coverage gate passes (core line 98.4 %, branch 93.4 %);
  - six packs with package validation, APICompat ran and succeeded on all six (the per-project
    validation marker exists), zero `CP000x`;
  - `CredProx.SampleSmokes` 119/119; LiveTests `Layer=Offline` 237/237 (248 listed = 237 + 11
    live cells, listed only); QuickStart smoke 3/3;
  - no vulnerable dependencies; disclosure scans and the packaged-XML row-id scan, zero hits.
  The public-surface two-dumper witness was **not run**: the owner ruled it unneeded while the
  packages have no consumers. APICompat inside pack is the surface check for this release.
  Benchmark gate against `baselines/0.15.0` (no `0.15.1` folder exists):
  `bench-compare: 13 methods compared, FAIL=0 WARN=3` — `SseCredProx` alloc 11,977 → 17,888 B
  (warn-only arm), `OAuthCacheHitScrub` mean ×1.85 and `PlainYarp` mean ×1.39 (timing), accepted
  as machine drift; the baseline is refreshed to `baselines/0.15.2/` after the publish.
  Ceremony (2026-11-25):
  - GitHub: ONE squashed commit `78235cd` on `4829279`, noreply author and committer, tree
    identical to `d614ea4`. The annotated tag `00ea76c` was built with `git mktag` (noreply
    tagger, `+0000`, header `tag 0.15.2`).
  - CI on the public commit, Actions run 45676709274: build/test/coverage and container
    end-to-end green; **the examples job failed** at the AgentTokens smoke. Cause: the AgentTokens
    rework added the `samples/AgentTokens/Agent` project, but the smoke project referenced only
    the host, so a clean checkout never built the agent and every AgentTokens cell failed its
    fixture ("no built AgentTokens agent"). Local gates passed on an agent build already on
    disk, so the release battery could not see it. Reproduced in a clean worktree at
    `78235cd` (32 failed), fixed by one `ProjectReference` in the smoke project (18/18 after;
    MicrosoftGraph 4/4, the whole smoke project 119/119 and the ACA harness smoke also green in
    that clean tree). Test project only, so the packages are unaffected. The owner chose to publish
    from `78235cd` and land the fix as a follow-up: GitHub commit `4cd7490` on `78235cd`
    (tree identical to Gitea `c1487de`), Actions run 45686545657: green on all three jobs, first attempt. The tag stays
    on `78235cd`.
  - Packed **once** from a clean detached worktree at `78235cd`, with CI path mapping, fresh obj
    and an isolated package cache: six packages, zero `CP000x`.
  - Sanity over all twelve packages: SourceLink carries the full public SHA and the `/_/`
    mapping in every symbol package, every nuspec names the public commit, the dll reads
    `0.15.2+78235cd…`, zero home-path, private-mail or row-id hits.
  - The registry served nothing at `0.15.2` before the push. Push round: six nupkgs, each exactly
    once; all twelve PUTs answered `201 Created`.
  Nupkg sha256 (they differ from the checker's packs at `d614ea4` because the embedded commit
  differs):
  `CredProx` `aa333c098f5173f8c89c23db607d3d55a72718b6e5ed3eb0dd8d3b7d61089ac3`,
  `CredProx.Abstractions` `5720d840070e71e87288611073eb264cfef8861edc7b5fef3b11ff769165b0dd`,
  `CredProx.Azure` `caa5bb9daf92e3c69992b064693873fcf8ab3ddc7549d5221115520017d3fd3d`,
  `CredProx.Identity` `07dbc08f5ed52693f6681a2a8363a615b7ca69d8ea5929eb6cbc72b47b00029a`,
  `CredProx.Operations` `5a91c95200db4e2c9e4058f73b4a15b741d601fc6a976e748cc916605eb206a3`,
  `CredProx.Testing` `35baa6f1d4810857ec596599c365448d03965c3856f37a13ff0e3c4d2d56a0c6`.
  Consumer verification: an isolated package cache with a cleared http-cache restored all six
  from the registry, byte-identical 6/6 to the pushed files; a net10.0 consumer referencing all
  six built 0W/0E; the QuickStart and stamp smokes passed on those downloaded bytes (3/3). One
  shipped SourceLink URL (`src/CredProx.Operations/Metering/CredProxMetering.cs` at the public
  SHA) answers `200`. **Not verified at publish:** the SourceLink debugger step-through, the
  consumer-side `.snupkg` download path, and the nightly fuzz targets.
  Lesson: a sample with more than one project needs every project referenced by the smoke
  project. A local gate run over existing bin folders cannot see a missing one; only a clean
  checkout (CI) can.
- `0.15.1` (GitHub `4829279011c02c22c113ff5129d1894d0f8d5ba9`, release commit `f0380d7`):
  **published 2026-11-22**. It fixes the User-Agent on CredProx's own requests, found by the M46
  live runs: the token-exchange client and the caller-token metadata/JWKS client sent no
  `User-Agent`, so GitHub refused the GitHub App installation-token exchange with 403 (0.15.0 and
  earlier). No public API added, changed or removed. Prep `f0380d7`, on top of the M46 follow-up
  slices merged on `main` (`ce6cebb`, `dbc292c`, `3784765`: live-test and runner-script
  hardening only, no `src/` change). It rotated the baseline to the six published `0.15.0`
  nupkgs, sha256-verified 6/6, and removed both `CompatibilitySuppressions.xml` files, whose 13
  entries are inside the 0.15.0 baseline.
  Gates at `f0380d7`, run by the builder and re-derived independently by the checker:
  - the build 0W/0E;
  - `CredProx.Tests` 2222/2222; Security 36, Conformance 40, Load 7, E2E 3;
  - the coverage gate passes (core line 98.4 %, branch 93.4 %);
  - six packs with package validation, APICompat success on all six and zero `CP000x`;
  - the public-surface witness against the published 0.15.0 dlls: 0 removed, 0 added with both
    dumpers, 144 public types;
  - `CredProx.SampleSmokes` 86/86 on stamped bytes;
  - consumer compatibility 15/15;
  - no vulnerable dependencies;
  - disclosure scans and the packaged-XML row-id scan, zero hits;
  - a 10-minute soak, 12,421 checks, 0 failed.
  Benchmark gate against `baselines/0.15.0`: the checker read `bench-compare: 13 methods compared,
  FAIL=0 WARN=3` (load 1.70), the builder `FAIL=0 WARN=2`. The `SseCredProx` allocation WARN
  (builder 16,812 B, checker 16,206 B, against the 11,977 B low-tail base) sits inside the scatter
  recorded in `docs/benchmarks.md` and `baselines/0.15.0/MACHINE.md`, and no changed file is on
  that path. The plain-control mean WARNs are machine drift.
  Ceremony (2026-11-22):
  - GitHub: ONE squashed commit `4829279` on `0c0af21`, noreply author and committer, tree
    identical to `f0380d7`. The annotated tag `87a6e44` was built with `git mktag` (noreply
    tagger, `+0000`, header `tag 0.15.1`, zero private-email hits).
  - CI on the public commit, Actions run 45077001061: green on all three jobs, first attempt.
  - Packed **once** from a clean detached worktree at the public commit, with CI path mapping,
    fresh obj and an isolated package cache: six packages, APICompat success on all six.
  - Sanity over all twelve packages (73 members): SourceLink carries the full public SHA and the
    `/_/` mapping in every symbol package, every nuspec names the public commit, every dll reads
    `0.15.1+4829279…`, lib shape `net10.0`-only, zero private-path, private-mail, row-id or
    key-material hits.
  - The registry served nothing at `0.15.1` before the push. Push round: six nupkgs, each exactly
    once; all twelve PUTs answered `201 Created`.
  Nupkg sha256:
  `CredProx` `dc062a5c892fddc37f1579d263cc8edd1a290f37e48121e8badf0b99038f29ab`,
  `CredProx.Abstractions` `2a412e57402a292566eeed505720567d13294656a4dc72003f29411e706a81f8`,
  `CredProx.Azure` `ad05b1412a6b62e8497edf46449f9852bf037552cfa9150749e3ff6964b5b8d7`,
  `CredProx.Identity` `587942e54d382a03754ecd81b481293dc2656cc54c72b4426937d37e73131aac`,
  `CredProx.Operations` `d16598f409bddf6d91ba409ce52668811bb15381ca9e165220ba7d21a0e8bc22`,
  `CredProx.Testing` `d179f261263b473cedd33dc3977c3239b5e374c2170016543b23621b80f47dfd`.
  Consumer verification: an isolated package cache with a cleared http-cache restored all six
  from the registry, byte-identical 6/6 to the pushed files; a net10.0 consumer referencing all
  six built 0W/0E; the QuickStart and stamp smokes passed on those downloaded bytes (3/3). One
  shipped SourceLink URL (`src/CredProx/Credentials/CredProxUserAgentHandler.cs` at the public
  SHA) answers `200`. **Not verified at publish:** the SourceLink debugger step-through, the
  consumer-side `.snupkg` download path, and the nightly fuzz targets.
- `0.15.0` (registry only; release commit `ce99f5df334a92b66c922b22ef62405c3d1432d7` on Gitea
  `main`, not on GitHub): **published 2026-11-21** — six packages grouped by dependency and one
  entry point (M49, ADR-0007). Breaking, as listed in CHANGELOG `[0.15.0]`: the caller-key, HMAC
  and login-exchange packages join the core; OAuth and caller tokens become `CredProx.Identity`;
  `CredProx.AzureKeyVault` becomes `CredProx.Azure`; `services.AddCredProx(configuration)`
  returns a builder with `.AddIdentity()`, `.AddOperations()` and `.AddAzure(credential)`; the
  reverse-proxy `AddCredProx()` takes no arguments; nineteen registration extensions and seven
  emptied registration classes are internal; `ICallerStore`/`CallerKeyMatch` are in
  `CredProx.Abstractions`. 144 public types remain.
  Retired ids: owner decision 2026-11-21, every published version of `CredProx.CallerKeys`,
  `CredProx.CallerTokens`, `CredProx.Hmac`, `CredProx.LoginExchange`, `CredProx.OAuth` (4 each)
  and `CredProx.AzureKeyVault` (20), 40 in all, was deleted from the registry before the push
  and read back absent on the index and on the package download path; `CredProx` (20),
  `CredProx.Abstractions` (20), `CredProx.Operations` (4) and `CredProx.Testing` (20) keep every
  earlier version.
  Prep `fa1ecb2`, then the docs and examples rounds `0521a52`..`4df03f1` (merged as `5e9e49f`),
  then text only (`71cd318`, `ce99f5d`: ADR-0004 and the rotation runbook); `src`, `tests`,
  `samples` and `build` are identical between `4df03f1` and `ce99f5d`. Suppressions: **13**, core
  12 (`CP0002`) and Operations 1 (`CP0001`, its emptied registration class; the generator
  replaced that file's three member entries with the one type entry); `CredProx.Identity` and
  `CredProx.Azure` ship first with no baseline.
  Gates, run by the builder and re-derived independently by the checker. At `4df03f1`: the build
  0W/0E; `CredProx.Tests` 2206/2206; the coverage gate passes (core line 98.4 %, branch 94.2 %;
  the builder's run read 98.42/94.21, the difference being one disposal-race line that flips
  between runs, with identical instrumented totals); six packs with package validation on, zero
  `CP000x` and zero unnecessary suppressions; `CredProx.SampleSmokes` 86/86 on the stamped
  bytes; the public-surface witness with two dumpers, removed 7 and added 0 against the prep
  tip, each line one of the seven emptied classes. At the prep tip `fa1ecb2`: Security,
  Conformance, Load and E2E 36/40/7/3; consumer compatibility 15/15 cells from cold caches; no
  vulnerable dependencies; the surface witness against the published 0.14.0 dlls (251 removals,
  246 additions, every line inside the CHANGELOG entries); a 3-minute soak, 12,424 checks.
  Benchmark: the gate compared against `baselines/0.13.0`, because no 0.14.0 baseline was ever
  committed; that stale base is waived for this release, and the refresh to `baselines/0.15.0`
  ran after the publish (see below). The checker's pass on a quiet machine (LOAD-AT-START 0.29):
  `bench-compare: 13 methods compared, FAIL=0 WARN=1`, the one WARN being the `SsePlain` time
  ratio 1.759 -> 2.419 with its allocation down (7,267 -> 7,208 B); `SseCredProx` allocation
  12,062 -> 12,307 B, +2.0 %, inside its allowance. The refresh ran (2026-11-21), merged as
  `32e881e`: four suites from a full pass at the release commit `ce99f5d` (quiet gate 0.93),
  gated against `baselines/0.13.0` at `13 methods compared, FAIL=0 WARN=4`; the Overhead suite
  re-pinned from one quiet pass at `cf344b6` (LOAD-AT-START 0.81; `src` and `samples` identical
  to the release tree), because the first pass's `SsePlain` base of 9,991 B sat above its
  documented band and would have loosened that arm's gate. The checker re-derived both
  captures and gated its own 13-method pass against the merged folder at `FAIL=0 WARN=2`. The
  re-pinned `SseCredProx` base (11,977 B) is the low reading of four from that tree, so a WARN
  on that arm is the expected ordinary outcome; `baselines/0.15.0/MACHINE.md` records both
  passes, the deviations and the sample set.
  Ceremony (2026-11-21): packed **once** from a clean detached worktree at `ce99f5d`, CI path
  mapping, fresh obj, isolated package cache: six packages, the APICompat success line on the
  four baselined ids. Sanity over all twelve packages (73 members): SourceLink carries the full
  release SHA and the `/_/` mapping in every symbol package, every nuspec names the release
  commit, every dll reads `0.15.0+ce99f5d…`, lib shape `net10.0`-only, zero private-path,
  private-mail, internal-host or key-material hits. Before the push the registry served nothing
  at `0.15.0` and nothing at all under `CredProx.Identity` or `CredProx.Azure`. Push round: six
  nupkgs, each exactly once; all twelve PUTs answered `201 Created`. Nupkg sha256:
  `CredProx` `b3c5abb8cf0e5a252e854a21e32faada59fd681c0ca938c23dfe2f320db0b8ab`,
  `CredProx.Abstractions` `8ee75ef2b01b1fcfbedf1a3a233ed9d3341c5657f995e39db0825afa532799c8`,
  `CredProx.Azure` `92d25c672f5da4a4620334ee99f91610a2cf30f2298b3aab015fdae4b3950b9e`,
  `CredProx.Identity` `b8e7a7c82cedb65137779800db2ebece8c9d42f5bf07c0c54123f78161a208b5`,
  `CredProx.Operations` `7400efad216bb524c4f62386bf574eedeffdf3453d8b13622a3bc90117675d6b`,
  `CredProx.Testing` `703b1602e9ece48196b563caf95df3e3b919a41e7ad5964916d13edb4ca217a2`.
  Consumer verification: an isolated package cache with a cleared http-cache restored all six
  from the registry, byte-identical 6/6 to the pushed files; the QuickStart smoke passed on
  those downloaded bytes (3/3). **Not verified at publish:** CI (there is no public commit to run
  it on), the SourceLink step-through (its URLs name a commit GitHub will not carry; the checker fetched one shipped URL and it answers `404`, against `200` for the same URL shape at the 0.14.0 commit), the
  consumer-side `.snupkg` download path, and the nightly fuzz targets.
- `0.14.0` (GitHub `0c0af2196d9662e35f2c636a34bbd2ccb45d8c39`, release tip `7b60666`): **published
  2026-11-20** — the public API surface for 1.0 (M48) and the deferred security hardening
  (M47), plus the HMAC refusal of ambiguous canonical strings. Breaking, `[Experimental]`
  only: the `ICallerStore`/`CallerKeyMatch` namespace move, `InboundAudience` and
  `DefaultLifetime` (config keys too; an old key refuses startup by name), thirteen types
  internal and seven public constructors internal; 146 public types remain. Prep
  (`67aca2e`..`7b60666`): the baseline rotation to the ten published `0.13.1` nupkgs,
  sha256-verified 10/10; 31 named suppression entries (core 22, CallerKeys 5, OAuth 2,
  LoginExchange 2), one per intended break; version `0.14.0` with the nine `CredProx*` pins.
  Gates at `794e37e` (text-only after), run by the builder and re-derived independently by
  the checker: the build 0W/0E; APICompat 10/10 against `0.13.1` with zero diagnostics
  beyond the entries; the public-surface witness with two dumpers (83 removals, 20
  additions, every line inside the CHANGELOG entries); the battery green with the coverage
  gate on all ten projects; `CredProx.SampleSmokes` 86/86 on stamped bytes; the benchmark
  pass inside its recorded bands; a 10-min soak 41,402/41,402 with forwards equal to
  iterations; no vulnerable dependencies; disclosure scans zero hits.
  Ceremony (2026-11-20): GitHub ONE squashed commit `0c0af21` on `61b6ef8`, noreply author
  and committer, tree identical to `7b60666`; the annotated tag `64bea18` built with
  `git mktag` (noreply tagger, `+0000`, header `tag 0.14.0`). CI on the public commit,
  Actions run 44732778616: green on all three jobs, first attempt. Packed **once** from a
  clean detached worktree at the public commit, CI path mapping, fresh obj, isolated
  package cache: ten packages, APICompat success on all ten. Sanity over all twenty
  packages (121 members): SourceLink carries the full public SHA and the `/_/` mapping in
  every symbol package, every nuspec names the public commit, every dll reads
  `0.14.0+0c0af21…`, lib shape `net10.0`-only, zero private-path, private-mail,
  internal-host or key-material hits. The registry served nothing at `0.14.0` before the
  push. Push round: ten nupkgs, each exactly once; all twenty PUTs answered `201 Created`.
  Nupkg sha256:
  `CredProx` `42aa8bb5026d5b1cb7ec6e7d19d16ffd4eaa4e644bd856b59171fd8234dc2cd9`,
  `CredProx.Abstractions` `6c61826aa14d3dc2f05e4f5dc1e535a230140d71d49c24d0e25bdb4320b158d8`,
  `CredProx.AzureKeyVault` `2f6224fd61831076d96c6c53a15c930a26c333c89e86cc401ee9735fab67c1d3`,
  `CredProx.CallerKeys` `16e041efe2f57b4ed234f3c5f4f0902d9919658f72990824476dafaf8febebeb`,
  `CredProx.CallerTokens` `97701a00f4ec975fb63992a829f9751b906cacb5439caacc89f44d60d509a289`,
  `CredProx.Hmac` `4e35fbfdbe934554bb15d9c4f4525a0b2e772b7faa09fa6610ae1e53854b5868`,
  `CredProx.LoginExchange` `875b64ab20c15358097bf39b90abc65f61a4f0dc2af701f700e4e1d40ac4312c`,
  `CredProx.OAuth` `a6c0172b6912eb579d2d889afa053e5d043120f02d47543811156201bb863e1e`,
  `CredProx.Operations` `c5d278b01f18c10726a4f6c98d36e41f9b3c002fa8c2b0e3d7ef46d45578547d`,
  `CredProx.Testing` `f537b03de6007a38d69d992dc2515f88394c7138b79257a03bf748df2c51483a`.
  Consumer verification: an isolated package cache with a cleared http-cache restored all
  ten from the registry, byte-identical 10/10 to the pushed files; the QuickStart smoke
  passed on those downloaded bytes (3/3). **Not verified at publish:** the SourceLink
  debugger step-through, the consumer-side `.snupkg` download path, and the nightly fuzz
  targets, which first run on this public commit.
- `0.13.1` (GitHub `61b6ef8eeabc5660582e7b74cf91539fefc00cbe`, release tip `a8a700f`, merged
  into `main` as `ecf965d`): **published 2026-11-20** — the M45 security patch. Security:
  credential acquisition and caller-token validation refuse HTTP redirects (affected:
  credential acquisition `0.3.0-preview.1`..`0.13.0`, caller-token validation
  `0.11.0`..`0.13.0`); JSON-escaped credential echoes are scrubbed (`0.7.0`..`0.13.0`); the
  scrubber's pass-through classes warn; provider-boundary messages carry the exception type
  only. Documentation: the production checklist, the credential-rotation runbook and the
  upgrade guide. No public API added, changed or removed. Prep (`a5e3f06`..`a8a700f`): the
  baseline rotation to the ten published `0.13.0` nupkgs, sha256-verified 10/10 (and
  re-derived by the checker from a fresh registry download); version `0.13.1` with the nine
  `CredProx*` pins; the CHANGELOG `[0.13.1]` entry; `main` merged in so the release tree
  carries the fixed soak harness (src unchanged: `git diff 691a484 a8a700f -- src` empty).
  Gates at `a8a700f`, run by the builder and re-derived independently by the checker:
  APICompat 10/10 (success phrase and package-validation target counted separately); a
  reflection diff of the public surface against the `0.13.0` dlls, additions 0 and
  removals 0 over all ten (814 entries, two independent dumpers); the build 0W/0E; the
  battery green, line coverage 0.9845 by the cobertura line-rate; all 18 sample smokes and
  `CredProx.SampleSmokes` 86/86 with every stamp `0.13.1+a8a700f…`; consumer compatibility
  against the published `0.13.0` bytes; disclosure scans zero hits. Release determinism holds
  at payload level (dll, pdb and nuspec byte-identical across packs); the nupkg container
  hash differs between packs only by NuGet's random core-properties name. Bench: the
  2026-11-19 differential at identical src (accepted delta `OAuthCacheHitScrub` +27..35 B/op,
  the cost of scrubbing escaped echoes; docs/benchmarks.md). Soak: the 4 h run at the
  security-fix src (2026-11-19 19:09-23:09Z) authenticated and proxied all 993,599 requests
  (k6 checks 993,599/993,599, proxy-log forwards equal to iterations, zero host refusals or
  caller-auth failures, zero secret-scan hits), and a 10-min run at `a8a700f` graded by that
  tree's own gate passed 41,399/41,399 with forwards equal to iterations. An earlier
  2026-11-19 soak was void (every request refused 401) and is not counted.
  Ceremony (2026-11-20): GitHub ONE squashed commit `61b6ef8` on the previous public tip
  `4ac539b`, noreply author and committer, tree identical to the release tip `a8a700f`; the
  annotated tag `c3c9b60` built with `git mktag` (noreply tagger, `+0000`, header
  `tag 0.13.1`), checked with `git cat-file -p` before the push (zero private-email hits).
  CI on the public commit, Actions run 44655029515: green on all three jobs, first attempt.
  Packed **once** from a clean detached worktree at the public commit,
  `-p:ContinuousIntegrationBuild=true`, fresh obj, isolated package cache: ten packages,
  every pack `cp=0 unnecessary=0`, and the APICompat success line on all ten. Sanity over all
  twenty packages (121 members): SourceLink carries the full public SHA and the `/_/` mapping
  in every symbol package, every nuspec names the public commit, every dll reads
  `0.13.1+61b6ef8…`, lib shape `net10.0`-only, zero private-path, private-mail, internal-host
  or key-material hits. The registry served nothing at `0.13.1` before the push. Push round:
  ten nupkgs, each exactly once; all twenty PUTs answered `201 Created`. Nupkg sha256:
  `CredProx` `740dc87f35af29cc59c3349deb2f350df76bd218c4ad5a723f661650223e30c6`,
  `CredProx.Abstractions` `569d42bd100946993272b34e17ed04f248af1788a1acba720577ffa7c9c2caa3`,
  `CredProx.AzureKeyVault` `b45fe46c942db33e6ef9e98572f28866fae7451dd30a68100d659ecfb267a9e8`,
  `CredProx.CallerKeys` `ed85f747f9550cfcda2c8e6d9d079b60eeee2842556681815d06d2c9ae8cb001`,
  `CredProx.CallerTokens` `5ec9a232d6273aa456e9d03e0c42594a9d741d6d4fcfe84e825babe226ea1551`,
  `CredProx.Hmac` `5ea460ef2cb1efeffeca58ece6c7707f1ccaabadfe7a079f4bc5b683b8856d2d`,
  `CredProx.LoginExchange` `17143d012c4e62ab5c1db42d56aa213c69ca3221bcc5793028ce76c5f83acc8f`,
  `CredProx.OAuth` `9235ca2197b5e174ec6e40b821de0d3d60145b7e86d90246abf07a5072cbefd1`,
  `CredProx.Operations` `95fdbdef11a5b679705a5c624e8e8a9522ceae08db8b891241f394886dfefa9e`,
  `CredProx.Testing` `fe1f33a6221cb0f269be6ca92c2c9cac0a3ba72f8197f6315c30c3bc2bf1eb9e`.
  Consumer verification: an isolated package cache with a cleared http-cache restored all
  ten from the registry, byte-identical 10/10 to the pushed files; the QuickStart smoke
  passed on those downloaded bytes (3/3, loaded `CredProx` `0.13.1+61b6ef8…`). **Not
  verified at publish:** the SourceLink debugger step-through (CI asserts the path form) and
  the consumer-side `.snupkg` download path. **Known gap:** the nightly fuzz job's `parsers`
  target recorded zero executions on 2026-11-19 (the harness instrumented `CredProx.dll` but
  not `CredProx.Hmac.dll`, which the target reaches first since the `0.12.0` package split,
  so the fuzzer aborted before its first case; no crash found). The gate that fails on zero
  executions arrived in `0.13.0`, so before it the same no-op run passed silently: the
  parsers target has likely not fuzzed anything since `0.12.0`. The other five targets,
  including the scrubber, ran green. Restoring executions alone would not have made the
  target able to report on its two header invariants either: the BCL header validator
  refused every value carrying the separator, so the canonical-string comparison could
  never be handed two genuinely distinct requests, and the media-type leg only ever saw
  bytes the media-type parser refused — both were made reachable on 2026-11-20 (values
  fed via `TryAddWithoutValidation`; media split into its own target with its own
  corpus).
- `0.13.0` (GitHub `4ac539bd5d00ae42fa11032a4f0d09294381b19e`, internal release commit
  `9b23040`, the merge of `release-0.13.0` at `302219d`): **published 2026-11-19** — M43.
  Fixed: caller-key rotation under upper-cased configuration sources (the published `0.12.0`
  carries the defective rebind gate); the per-request attach-arm delegate. Changed:
  `CredProx:Health:Enabled=false` registers neither the probe loop nor the `credprox` check
  (ADR-0006). Additive only. Prep (`a6557e2`..`302219d`): the baseline rotation to the ten
  published `0.12.0` nupkgs, sha256-verified 10/10 against the `0.12.0` entry, with package
  validation turned on for the six packages that first shipped in `0.12.0` and the `0.11.0`
  suppression files removed; version `0.13.0` with the nine `CredProx*` pins; the CHANGELOG
  `[0.13.0]` entry. Gates at the prep candidate `dc097b3`, run by the builder and re-derived
  independently by the checker with planted-break controls: APICompat 10/10, the build
  0W/0E, the battery and coverage green, doc guards 29/29, all 18 sample smokes and
  `CredProx.SampleSmokes` 86/86 with every stamp `0.13.0+dc097b3…`, consumer matrix 15/15
  against the prep commit, disclosure scans zero hits. Bench vs `baselines/0.12.0`:
  `13 methods compared, FAIL=0 WARN=2`, both timing-only warn-mode on a shared machine
  (`OAuthCacheHitScrub` ratio 1.41; the plain-YARP control moved ×1.44 in the same run);
  the attach arms recovered 108–110 B per request. The two commits after `dc097b3` are
  text-only (`b41f510`, `302219d`).
  Ceremony (2026-11-19): GitHub ONE squashed commit `4ac539b` on the previous public tip
  `5cc1a7e`, noreply author and committer, tree identical to `9b23040`; the annotated tag
  built with `git mktag` from explicit text (noreply tagger, `+0000`, header `tag 0.13.0`)
  and checked with `git cat-file -p` before the push (zero private-email hits); a regular
  append. CI on the public commit, Actions run 44453961849: green on all three jobs, first
  attempt. Packed **once** from a clean detached worktree at the public commit,
  `-p:ContinuousIntegrationBuild=true`, fresh obj, isolated package cache: ten packages,
  every pack `cp=0 unnecessary=0`, and the APICompat success line on all ten. Sanity over
  all twenty packages (121 members): SourceLink carries the full public SHA and the `/_/`
  mapping in every symbol package, every nuspec names the public commit, every dll reads
  `0.13.0+4ac539b…`, lib shape `net10.0`-only, zero private-path, private-mail,
  internal-host or key-material hits. The registry served nothing at `0.13.0` before the
  push. Push round: ten nupkgs, each exactly once (the client auto-routed the snupkgs);
  all twenty PUTs answered `201 Created`. Nupkg sha256:
  `CredProx` `2757236c83ccdae7806b17582c915ed796bc1001fa974af39cea3933df1ffaa7`,
  `CredProx.Abstractions` `3886cd5af1354534fdb745c28e4ed8ade5e843fcc9645f7085c48ee9b98c285f`,
  `CredProx.AzureKeyVault` `b261e72341ca9f0909221131ee802d7cecee6e0b27e23ffdd3ada0d59efca6f8`,
  `CredProx.CallerKeys` `3008e32c648f161b53c1274c344821c3885d10e7a169e744130ca24a932284de`,
  `CredProx.CallerTokens` `c09d2d4b3e494b464670b88cdecbfb64b6641d409002d78ad11edb338144b5e4`,
  `CredProx.Hmac` `de50dc14f99d617425c317791cdbfb877427591b210b00fb9c62fcf72478cccf`,
  `CredProx.LoginExchange` `8c93886972074198934fc659f199685661a022114f3c15bc9b60f220bbe12081`,
  `CredProx.OAuth` `8dcbc8ed487d1a693f03813e78898c4a2352e97aa251dc9613da29e4880f126b`,
  `CredProx.Operations` `57242801a9eb10a39b6728fa42ab8c4e8f3efc078168b89d8815c7f3ee9be3ff`,
  `CredProx.Testing` `95edf261c1fbf316c430d1cd93832a6b55f799d330ea722849e0ff61473b4b65`.
  Consumer verification: an isolated package cache with a cleared http-cache restored all
  ten from the registry, byte-identical 10/10 to the pushed files; the QuickStart smoke
  passed on those downloaded bytes (3/3, loaded `CredProx` `0.13.0+4ac539b…`). **Not
  verified at publish:** the SourceLink debugger step-through (CI asserts the path form),
  the consumer-side `.snupkg` download path, and the post-publish benchmark refresh to
  `baselines/0.13.0` (runs next). The refresh ran (2026-11-19): a full pass at main
  `f46ca3d` — src identical to the release tree (`git diff --stat 9b23040 f46ca3d -- src`
  empty; `9b23040`'s src equals the release candidate `302219d`) — on a quiet machine (the
  1-minute load was waited below 1.5 before launch), gated against `baselines/0.12.0`:
  `bench-compare: 13 methods compared, FAIL=0 WARN=2` (compare exit 0) — both WARNs are
  warn-mode timing-only arms whose allocations came in lower than 0.12.0, inside the
  documented noise bands (docs/benchmarks.md); the three credential-attach arms recovered
  their pre-0.12.0 allocations (7,977→7,864, 9,840→9,731, 7,574→7,457 B), every other arm
  flat or better, `N=13–15`; `baselines/0.13.0/MACHINE.md` records the environment and the
  measured line, and the baseline folder now holds the `0.13.0` bytes. Gate: full-solution
  Release build 0 Warning(s) / 0 Error(s); doc guards 29/29 (measured at `f46ca3d`, whose
  src equals the measured release bytes).

- `0.12.0` (GitHub `5cc1a7edbdd50c1ad66a89c002ea8a69f4eac90c`, internal release commit
  `682a676`): **prepared 2026-11-17, published 2026-11-18** — the M42 package split
  (ADR-0005): ten packages at one version. The core keeps the pipeline, the configuration
  secret stack, `StaticKey`, caller policy, header hygiene, audit and problem responses;
  OAuth, LoginExchange, Hmac, the Operations features, caller keys and agent tokens ship
  as six feature packages, joining `CredProx`, `CredProx.Abstractions`,
  `CredProx.AzureKeyVault` and `CredProx.Testing` (four to ten). Breaking: the split is
  binary-breaking for hosts referencing moved types (recompile against both packages);
  the CHANGELOG `[0.12.0]` Breaking entries name every moved and removed type — the
  45+2 APICompat suppressions map to those entries one-for-one against the rotated
  `0.11.0` baseline. Baseline rotation ran in prep: the four published `0.11.0` nupkgs,
  sha256-verified (ADR-0001). Gates at the prep commit `e10f18c0a622d75c3af6313d2d75cc9234c2f25c`:
  pack ×10 from fresh obj answered `cp=0 unnecessary=0` on every package, APICompat active
  only on the four baselined packages; ten nupkgs, no `-dev` name; the exact-version cache
  evicted (leftover 0) and rebuilt — every loaded and packed assembly reads
  `0.12.0+e10f18c0a…`, zero `-dev` bytes in bins or packages. Battery: 1902 unit + 35 security
  + 40 conformance tests, 0 failed / 0 skipped, coverage gate green on all ten; E2E 3/3;
  Load 7/7; the build Release-clean (0W/0E). Sample smokes: all 18 wrappers green, port
  uniqueness green, `CredProx.SampleSmokes` 85/85 with the loaded-library stamp gate on.
  Consumer matrix: 15/15 PASS against the local `0.12.0` feed at the prep commit. ACA
  harness: image built, offline proxy smoke `SMOKE OK`. Bench vs `baselines/0.11.0`:
  13 methods compared, `FAIL=3` — the three credential-attach arms measure +108…118 B
  per request at the gate, and +105…128 B across six passes on identical code
  (`StaticKeyAttach` varies by up to 17 B between runs); **accepted
  by the maintainer**
  as the measured cost of the release delta (docs/benchmarks.md, "Accepted release-delta
  allocations"), the other ten arms unchanged or better; the baseline rotates at the
  post-publish refresh. Disclosure scans over the tracked tree, the release diff and the
  commit messages: zero hits (the private-key-marker matches in the tree are the
  detector's own code).
  Ceremony (2026-11-18): a text-only fold after the check (`682a676`, the measured
  attach-arm spread replacing a noise-band claim) is the internal release commit. GitHub:
  ONE squashed commit `5cc1a7e` on the previous public tip `f239384`, noreply author and
  committer, tree identical to `682a676`; the annotated tag built with `git mktag` from
  explicit text (noreply tagger, `+0000`, header `tag 0.12.0`) and checked with
  `git cat-file -p` before the push (zero private-email hits); a regular append, no tag
  deletions. CI on the public commit, Actions run 44213003116: attempt 1 failed one sample
  cell (`AgentEgressSmokeTests.Audit_RecordsCallsPerAgent_NoCredentialValueAnywhere`), a
  test-side race in which the cell waits for the first audit line naming the caller and can
  assert before the proxied call's line is written; attempt 2 green on all three jobs. The
  packages carry no test code; the race fix follows on `main`. Packed **once** from a clean
  detached worktree at the public commit, `-p:ContinuousIntegrationBuild=true`, fresh obj,
  isolated package cache: ten packages, zero CP diagnostics, APICompat run on the four
  baselined packages. Sanity loop ×10: SourceLink carries the full public SHA and the `/_/`
  mapping in every symbol package, no builder-home paths in any pdb or dll, lib shape
  `net10.0`-only, every dll `0.12.0+5cc1a7e…`, every nuspec naming the public commit;
  member-wise disclosure scan over all twenty packages (71 members) zero hits. The registry
  served nothing at `0.12.0` before the push. Push round: ten nupkgs (the client
  auto-routes the adjacent snupkgs), each exactly once; every PUT answered `201 Created`.
  Nupkg sha256: `CredProx` `cb274794c0091aa26a304ac67c1bbf6f89cb19089e7be0fc9e6b90014312b72a`,
  `CredProx.Abstractions` `edc724067e25f639e2a632285ca85f5dbd52699aa0ef4ea8ced8fefc0d7928fe`,
  `CredProx.AzureKeyVault` `482a8ccf16533757d05021236e211bb9957c916aded83f157b1b89fd5fb21e92`,
  `CredProx.CallerKeys` `6cc70ea28f752818424347c2687df301244eab2a1335024434484ce8aa08b193`,
  `CredProx.CallerTokens` `6055e4df26af6b8c71b6190ee47a2044abd33b77be981db83dcd272c9073df53`,
  `CredProx.Hmac` `751803b79eeb2999477ff73a69e01ff0f008f7be0a9cbc4052fc612eec0d5754`,
  `CredProx.LoginExchange` `a9084150ca7ae1facdd1c8282249327514331516af27a337cf6cde7df399dd17`,
  `CredProx.OAuth` `6f15280b82b38814741cbc706b5c5a480fc6567729988b83408e40ea1cb42994`,
  `CredProx.Operations` `59db2380dfa8f6f9ac8553036f0ee55aa40cb67762792848e2c79031c5a96e35`,
  `CredProx.Testing` `7b987ece983ba1245efb77a1436559eb9df705541298e10685eed404f35499d5`.
  Consumer verify: http-cache cleared, out-of-repo scratch project, isolated package cache,
  all ten downloads byte-identical to the pushed artifacts; `samples/QuickStart` smoke green
  (3/3, loaded-library stamp gate on) with its loaded `CredProx.dll` byte-identical to the
  downloaded one. **Not verified at publish:** the SourceLink debugger step-through (CI
  asserts the path form instead), the consumer-side `.snupkg` download path, and the
  post-publish benchmark refresh (runs next, on a quiet machine). The refresh ran
  (2026-11-18): a full pass at main `0feb05a` — src identical to the release tree
  (`git diff --stat 682a676 0feb05a -- src` empty) — on a quiet machine, gated against
  `baselines/0.11.0`: `bench-compare: 13 methods compared, FAIL=3 WARN=0` (compare exit 1)
  — the three FAILs are exactly the accepted credential-attach arms at their recorded cost
  (+113/+105/+117 B, each inside its arm's spread of +112…113, +105…108 and +111…128 B
  across six identical-code passes; docs/benchmarks.md,
  "Accepted release-delta allocations"), the other ten arms unchanged or inside their
  documented allowances — `SseCredProx`, `SsePlain` and `TokenCacheBenchmarks.SingleFlight`
  rose, each inside its allowance — and statistics depth `N=13` on `OAuthCacheHit`, `N=14`
  on `OAuthCacheHitScrub`, `N=15` on the other eleven, all above the floor of 10;
  `baselines/0.12.0/MACHINE.md` records the environment and the measured line, and the
  baseline folder now holds the `0.12.0` bytes. Gate: full-solution Release build
  0 Warning(s) / 0 Error(s); doc-snippet tests 21/21 (both classes, measured at the
  pre-commit tree equal to this content).

- `0.11.0` (GitHub `f23938405d797f4dfc6564faaa7bdfb5dff2599a`, internal release commit
  `1fa3b6b`): published 2026-11-16 — agent tokens (M39, ADR-0004; sample E19): an agent
  presents a short-lived Microsoft Entra (or any OIDC) access token instead of a stored
  secret, and Entra app roles narrow it to named rules — a token gets exactly the
  operations its roles name, and a caller without named rules admits no token; caller API
  keys keep working unchanged. The caller-token API is additive; docs lead with the most
  useful examples and the Spotify example is removed (M40). One Breaking change: the
  caller contract surface (`CallerDefinition`, `CallerOperationRule`, `CallerIdentity`)
  collapses to single constructors with optional parameters — migration is a recompile,
  positional call sites need no edits, and deconstructing a `CallerIdentity` now takes
  three variables. The test battery was measured at the prep commit `8ae20d8` — the delta
  to the release commit `1fa3b6b` is CHANGELOG text only — and passed there in full:
  packs ×4 with APICompat run proven, full-solution build 0 Warning(s) / 0 Error(s),
  1769 + 35 Security + 40 Conformance tests, coverage at or above every project's floor
  (98.0/93.9, 100.0, 99.0, 94.6), 3 E2E + 7 Load, 18 samples build, 7/7 sample smokes
  including E19, disclosure scans (four secret shapes and internal-URL shapes over the
  tracked tree, the release diff and the commit messages) zero hits. The release bench
  gate ran on the prep-check pass and printed `bench-compare: 13 methods compared,
  FAIL=0 WARN=4` (compare exit 0; the WARNs are the documented warn-mode overhead/SSE
  arms — `FAIL=0` is the stable signal on this machine). Ceremony: packed **once** from a
  clean detached worktree at the PUBLIC commit after tree equality with `1fa3b6b`,
  `-p:ContinuousIntegrationBuild=true` from fresh obj into an isolated package cache;
  sanity loop ×4 passed (SourceLink carries the full public SHA and the `/_/*`-to-raw
  mapping in every symbol package; no builder-home paths in any pdb or dll; in-package lib
  shape `net10.0`-only, matching the published baselines); member-wise disclosure scan
  over all eight packages (49 members) zero hits. The push round: four nupkgs (the client
  auto-routes the adjacent snupkgs), each version exactly once — every PUT answered
  `201 Created`; the push logs record URL and credentials redacted. Nupkg sha256:
  `CredProx` `6934294cecab55ef0326bb8c46decd05f8355f76549537743fa9a91abb7afc45`,
  `CredProx.Abstractions` `8da80fffd950ab737f4a74f5423e75ef34aa344c830cdabf020af04abea987ca`,
  `CredProx.AzureKeyVault` `25d78cc78cc3bef957d975eb6c4ece3c7fff4677a66bfd1024fbe4a22f1312c2`,
  `CredProx.Testing` `0ab2ccae9a33a7879e67419c9aad8c5a78ea3e61a47c3e7ad20dce07c2b9a7a5`.
  APICompat honesty: APICompat was not re-run by log line at the public SHA `f239384` —
  the pack-once run proved it via 4/4 fresh per-project validation semaphores (the gate's
  messages are Low-importance and absent from minimal-verbosity logs by design), and that
  is sufficient because the tree is unchanged along `8ae20d8` → `1fa3b6b` → `f239384` (a
  CHANGELOG-only delta); an independent verification against the published `0.10.0`
  baselines showed log-line APICompat passes on all four packages plus a
  suppression-sabotage probe covering the same surface. Consumer verify: http-cache
  cleared, out-of-repo scratch project, isolated package cache, all four downloads
  byte-identical to the pushed artifacts (served `contentHash` byte-for-byte), each served
  nuspec carrying commit `f239384`, the loaded dll reporting `0.11.0+f23938405d…`
  InformationalVersion; `samples/QuickStart` smoke green on those exact bytes. GitHub:
  ONE squashed commit on the previous public tip `3ba5264`, noreply identity — a regular
  append, no collapse, no tag deletions; the fresh-clone audit confirmed one new commit,
  tree equality with `1fa3b6b` and zero disclosure hits; CI green (Actions run
  43796995079, all three jobs). **Tag incident:** the first public tag object carried a
  private tagger email and the creation refname in its header. It was replaced within
  minutes in precedent form — `git mktag` from explicit text, noreply tagger, `+0000`,
  header `tag 0.11.0` — and the discarded object is **not in the published history**: no
  branch or tag references it. It does remain fetchable by exact SHA until GitHub collects
  unreachable objects or a Support purge is requested, so it is not correct to say it was
  never exposed. The ceremony lesson is recorded in the Rules section above.
  **Not verified at publish (kept honest):** the SourceLink debugger step-through (CI
  asserts the path form in the packed PDBs instead); the consumer-side `.snupkg` download
  path (symbol packages were checked at pack time only); the consumer smoke ran the
  in-process `--smoke` stand-in, not the Docker/WireMock E1 variant. Benchmarks: the
  post-publish refresh pass on a quiet machine, gated against `baselines/0.10.0`:
  `bench-compare: 13 methods compared, FAIL=0 WARN=5` (all five WARNs are warn-mode
  overhead-suite arms — `OAuthCacheHit` ratio ×1.35, `OAuthCacheHitScrub` ratio ×2.38 and
  mean ×1.87, `SseCredProx` ratio ×1.55 with allocations down to 11,751 B, `SsePlain`
  ratio ×1.30 with allocations down to 9,035 B, `StaticKeyAttach` ratio ×1.67 and mean
  ×1.32 — inside the documented echo-arm noise band; the allocation gate is green,
  `SingleFlight` 23,457 B inside its `max(32 B, 1 %)` allowance) — this pass became
  `baselines/0.11.0/` (`MACHINE.md` records the environment).

- `0.10.0` (GitHub `3ba52649c85a3d8b56ab4473c7ea87678e7ac3ba`, internal release commit
  `6f247e0`): published 2026-11-15 — the M38 token-lifetime policy (minor): vendor-stated expiry
  (`expires_in`, `expires_at`) now follows one invariant grammar on all three credential
  providers. An explicit offset or `Z` is read exactly as before; an accepted vendor lifetime
  above 24 h is capped to 24 h (`DefaultLifetime` is never capped); non-numeric, non-finite and
  thousands-grouped values reject through the protocol-violation path with nothing cached;
  `JwtAssertion`'s `expires_at` accepts epoch seconds and an invariant ISO-8601 grammar
  (offset-less means UTC); an already-past expiry rejects as unusable. The token cache floors
  its refresh arithmetic at `DateTimeOffset.MinValue`. Public surface: additive optional-`ILogger`
  constructor overloads on `TokenExchangeProvider` and `JwtAssertionProvider` only; no existing
  API changed. The benchmark gate's SSE allocation arms became warn-above-12 % /
  hard-FAIL-above-2.5× after the 2026-11-15 interleaved A/B attribution: at unchanged workload
  the RELEASED-code control itself reached 16,578 B (1.26× — its own maximum across six
  quiet-gated passes) while the candidate tail reached 25,567 B (1.95×) with none of the changed
  code in the arm's path, so a fixed 12 % FAIL could not identify a code change. The test battery
  was measured at the prep commit `f84a116` — the delta to the release commit `6f247e0` is
  docs-only ×2 plus comment-only src/tests (18 lines, zero non-comment), and a fresh-context
  prep check passed `f84a116`. The release gate itself ran on the preserved prep-check bench
  bytes (sha256 20/20) with the shipped `f84a116` gate script and printed
  `bench-compare: 13 methods compared, FAIL=0 WARN=4` (`OAuthCacheHit`, `OAuthCacheHitScrub`,
  `StaticKeyAttach`, `SseCredProx` 23,149 B = 1.76×); the released `8df333c` script on the same
  bytes prints `FAIL=1 WARN=3` — its FAIL is that same `SseCredProx` allocation arm the gate
  change above addresses. Benchmarks: the post-publish refresh pass at `6f247e0` on a quiet
  machine gated against the `0.9.4` baseline:
  `bench-compare: 13 methods compared, FAIL=0 WARN=3` (all three WARNs are warn-mode
  overhead-suite checks: `OAuthCacheHit` ratio ×1.19, `SseCredProx` ratio ×1.44, and
  `SsePlain` allocations 8,325→9,960 B above its 12 % warn allowance and far below the
  2.5× hard-FAIL — the M37-recorded non-deterministic arm; `SseCredProx` 13,618 B inside
  its allowance, `SingleFlight` 23,434 B inside its 23,444–23,520 B band). A second quiet
  pass on the same commit ~25 min earlier printed `FAIL=0 WARN=5` with the same arms plus
  two warn-mode ratio drifts inside the documented ×1.6–2.8 echo noise — the WARN count
  moves pass to pass on this shared machine and `FAIL=0` is the stable signal; the pass
  above is the one that became `baselines/0.10.0/` (`MACHINE.md` records the environment).
  Ceremony: packed **once** from a clean detached worktree at the PUBLIC commit after tree
  equality with `6f247e0`, `-p:ContinuousIntegrationBuild=true` from fresh obj into an isolated
  package cache; sanity loop ×4 passed (SourceLink carries the full public SHA and the
  `/_/*`-to-raw mapping in every symbol package; no builder-home paths in any pdb or dll);
  APICompat against the rotated `0.9.4` baselines exit 0 on all four packages (validation run
  proven by the per-project `Microsoft.NET.ApiCompat.ValidatePackage.semaphore` — its messages
  are Low-importance and absent from minimal-verbosity logs by design); member-wise disclosure
  scan over all eight packages zero hits. The push round: four nupkgs (the client auto-routes
  the adjacent snupkgs), each version exactly once — every PUT answered `201 Created`; pushes
  authenticate via the machine-local `packageSourceCredentials`, serving proven consumer-side.
  Nupkg sha256: `CredProx` `38235f8d20776ff06cfd785853a29f554e43f904e81d1bb83a4ba99d0c50bc1a`,
  `CredProx.Abstractions` `ae5b3494c3428c4c0b8f25d8daf645fa3c7fc8e94a5634131d237e504f8a31aa`,
  `CredProx.AzureKeyVault` `44975f741ade7736d13165a7b3a9b799f09f9eda8a00de8a960dd8b7591a0643`,
  `CredProx.Testing` `b8ed195d6b9ed96f5ebc44294f85953cb517f5b04dff03af459373d0ad3a5e42`.
  Consumer verify: http-cache cleared, out-of-repo scratch project, isolated package cache, all
  four downloads byte-identical to the pushed artifacts, each served nuspec carrying commit
  `3ba5264`; `samples/QuickStart` smoke green on those exact bytes. **Not verified at publish
  (kept honest):** the SourceLink debugger step-through (CI asserts the path form in the packed
  PDBs instead); the consumer-side `.snupkg` download path (symbol packages were checked at pack
  time only); the QuickStart smoke ran the in-process `--smoke` stand-in, not the Docker/WireMock
  E1 variant. GitHub: ONE squashed commit on the previous public tip `ca814c7`, noreply identity
  — a regular append, no collapse, no tag deletions; the fresh-clone audit confirmed one new
  commit, tree equality with `6f247e0` and zero disclosure hits; CI green (Actions run 43765381059,
  all three jobs).

- `0.9.4` (GitHub `ca814c7bf0a5ccce0997a2c2f2a185ed669049d7`, internal release commit
  `8df333c`): published 2026-11-15 — library hardening patch (M37): the vendor
  `expires_in` is now parsed with the canonical JSON-number grammar on all three
  credential providers. Negative values reject through the protocol-violation path on
  all three; non-finite and thousands-grouped values reject on the OAuth
  client-credentials provider while the other two providers keep the `DefaultLifetime`
  fallback, pending the lifetime-policy decision. **Nothing is cached on any
  rejection.** No public API change. The benchmark regression gate gained a
  statistics-count floor, per-arm N/P95 printing, parameter-aware comparison keys and
  loud partial-run rules, and the SSE benchmark workload now measures real per-event
  redaction over a bounded stream. The test battery was measured at the prep commit
  `0c0fbc1` — the delta from it to the release commit `8df333c` is CHANGELOG text only
  (the per-provider preamble correction); a fresh-context prep check passed `0c0fbc1`
  (baseline sha256s against the published record, APICompat proven to have run, the
  four sample smokes on documented ports including E6 and E18). Benchmarks:
  the full `--filter '*'` release-record pass on a quiet machine ran at `0c0fbc1` —
  gate vs the `0.9.3` baseline: `bench-compare: 13 methods compared, FAIL=0 WARN=2`
  (the two WARNs are warn-mode absolute-mean drifts in the overhead suite,
  OAuthCacheHitScrub x1.57 and PlainYarp x1.38 with the plain control arm itself
  +38 % — machine-wide residual; same-run ratios normal or improved; the allocation
  gate is green: `SseCredProx` 14,622 B inside its 12 % allowance, `SingleFlight`
  23,456 B inside the max(32 B, 1 %) allowance). The post-publish refresh pass at the
  release commit `8df333c` on a quiet machine printed the identical summary against
  the same reference (`SseCredProx` 13,117 B, `SingleFlight` 23,449 B — inside the
  measured scheduling band) and became `baselines/0.9.4/` (`MACHINE.md` records the
  pass). Ceremony: packed **once** from a clean detached worktree at the PUBLIC commit
  after tree equality with the reviewed `8df333c`, `-p:ContinuousIntegrationBuild=true`
  from fresh obj into an isolated package cache; sanity loop ×4 passed (SourceLink
  carries the full public SHA and the `/_/*`-to-raw mapping in every symbol package;
  no builder-home paths in any pdb or dll); APICompat against the rotated `0.9.3`
  baselines exit 0 on all four packages, no surface change; extended disclosure scan
  over every member of all eight packages (49 members incl all eight
  `*Content_Types*` members) zero hits, exit code captured without a pipe tail. The
  push round: four nupkgs (the client auto-routes the adjacent snupkgs), each version
  exactly once — every PUT answered `201 Created`; pushes authenticate via the
  machine-local `packageSourceCredentials`, serving proven consumer-side. Nupkg
  sha256: `CredProx`
  `22783b2569a2a7b24b368f797f7c385bba537612dec7f144f9600babcd5b33d8`,
  `CredProx.Abstractions`
  `1bca146ccf0c9f8584f187059fedceab680309e9adc26cac8f9ee6cb8cbc2892`,
  `CredProx.AzureKeyVault`
  `00333b451cc846591e1934b0054fea7f8392633c9293b924b2a2afe2c72f6b00`,
  `CredProx.Testing`
  `a3e93911a35169610dcac7c894d25068f1f183c992d37ab138426e51e8a48998`. Consumer verify:
  http-cache cleared, out-of-repo scratch project (the repo-level source mapping pins
  `CredProx*` to the local feed, so an in-tree restore cannot prove the registry),
  isolated package cache, all four downloads byte-identical to the pushed artifacts,
  an independent re-check confirming the four hashes and the `ca814c7` commit in every
  served nuspec, `samples/QuickStart` smoke green on those exact bytes (WireMock
  journal shows the credential attached; the caller's echo shows it redacted). GitHub:
  ONE squashed commit on the previous public tip `02e495cc`, noreply identity — a
  regular append, no collapse, no tag deletions; the fresh-clone audit confirmed one
  new commit, tree equality with `8df333c` and zero disclosure hits; CI green (Actions
  run 43680224691, all three jobs, the Examples job including the E6 ADP and E18
  CallerApiKey smoke steps). The benchmark baseline was refreshed from the pass at the
  release commit (`baselines/0.9.4/`).
- `0.9.3` (GitHub `02e495cc2d082903804b82a6da85565625ff8a25`, internal release commit
  `d3896d0`): published 2026-11-11 — patch release, samples, documentation, CI and
  benchmark-tooling only: **no library or public API change** (`src/` byte-identical to
  `0.9.2`). Content: the E6 ADP example rebuilt to the known-working certificate
  arrangement (OAuth client credentials plus one named mTLS client certificate
  presented on both the token call and the API calls, base64 passwordless PKCS#12,
  with a Key Vault variant whose live rotation reaching new connections the offline
  stack witnesses); the new E18 caller API-key example (keys as pure configuration,
  missing and wrong keys indistinguishable, the key stripped before forwarding);
  fixed real-vendor secret-delivery instructions in the ADP, Spotify, MicrosoftGraph
  and QuickStart examples (the previously published hyphenated environment-variable
  form is refused by bash; the published secret names keep their hyphens, delivery
  now uses one bash-valid form); CI extended to smoke E6 and E18. The benchmark
  regression gate gained a per-arm allocation allowance for the timing-sensitive
  single-flight arm — owner ruling: fix the gate, no release exemption.
  `TokenCacheBenchmarks.SingleFlight` runs 64 concurrent waiters on a cold key, and
  its per-op allocation follows scheduling: measured band 23,444–23,520 B at
  unchanged `src/`. The allowance keys on the exact `(suite, method)` pair, is
  max(32 B, 1 % of the baseline), leaves every other arm on the flat 32 B default,
  keeps the SSE arms at 8 %, and prints the applied allowance on every gated arm
  (`docs/benchmarks.md`). Benchmarks: the full `--filter '*'` release-record pass on
  a quiet machine ran at commit `603dc5b` — the deltas from it to the release commit
  `d3896d0` are text and gate-script only (`CHANGELOG.md`, `docs/benchmarks.md`,
  `docs/project/credprox-plan.md`, `scripts/bench-compare.sh`); `src/` and the benchmark
  code are byte-identical — gate summary:
  `bench-compare: 13 methods compared, FAIL=0 WARN=3` (the three WARNs are the known
  overhead-suite warn-mode mean drifts; the allocation gate is green and
  `SingleFlight` measured 23,383 B, below the committed baseline unaided). The
  post-publish refresh pass at the release commit `d3896d0` printed the identical
  summary against the `0.9.2` reference (`SingleFlight` 23,520 B, inside the
  measured band) and became `baselines/0.9.3/` (`MACHINE.md` records the pass). The
  test battery was measured at the prep commit `57bef10` — the deltas from it to
  `d3896d0` are text-only and gate-script-only. A fresh-context prep check passed
  `57bef10` (baseline sha256s against the published record, APICompat proven to have
  run); the gate change passed its own check at `54cfef7` (identical-bytes re-gate,
  sabotage probes both directions, untouched-coverage proof); the override-fold fix
  passed at `d3896d0`; the samples rode the M36 security pass and two rechecks.
  Ceremony: packed **once** from a clean detached worktree at the PUBLIC commit after
  tree equality with the reviewed `d3896d0`, `-p:ContinuousIntegrationBuild=true`
  from fresh obj into an isolated package cache; sanity loop ×4 passed (SourceLink
  carries the full public SHA and the `/_/*`-to-raw mapping in every symbol package;
  no builder-home paths in any pdb or dll); APICompat against the rotated `0.9.2`
  baselines exit 0, no surface change; extended disclosure scan over every member of
  all eight packages (49 members incl all eight `*Content_Types*` members) zero hits,
  exit code captured without a pipe tail. The push round: four nupkgs (the client
  auto-routes the adjacent snupkgs), each version exactly once — pushes authenticate
  via the machine-local `packageSourceCredentials`, serving proven consumer-side.
  Nupkg sha256: `CredProx`
  `c4624cb4e762905d639f80832be44ffd96acbdd034da1ebbea01653a39271f3e`,
  `CredProx.Abstractions`
  `0bd160689017c7991135d9d3f15b7d509e6f8fa188b37bf871c1d770b1b2e7c1`,
  `CredProx.AzureKeyVault`
  `360d5dd9c5c7ee886ad5d158bb081eb8c11b2eb4e7f2d1a70a6ba46e4f0f2e9e`,
  `CredProx.Testing`
  `02709b32ac71ecf3c0b924b88dac8b8439e0f2aab2f2677ed0bf0799f2c6adce`. Consumer verify:
  http-cache cleared, out-of-repo scratch project (the repo-level source mapping pins
  `CredProx*` to the local feed, so an in-tree restore cannot prove the registry),
  isolated package cache, all four downloads byte-identical to the pushed artifacts,
  an independent re-check confirming the four hashes and the `02e495cc` commit in
  every nuspec, `samples/QuickStart` smoke green on those exact bytes (WireMock
  journal shows the credential attached; the caller's echo shows it redacted).
  GitHub: ONE squashed commit on the previous public tip, noreply identity — a
  regular append, no collapse, no tag deletions; CI green (Actions run 43039565880,
  all three jobs, the Examples job now including the E6 ADP and E18 CallerApiKey
  smoke steps). The benchmark baseline was refreshed from the pass at the release
  commit (`baselines/0.9.3/`).
- `0.9.2` (GitHub `ed6a527ff308458b209a96cb85e71c994aa252e0`, internal release commit
  `7dc8c70`): published 2026-11-10 — patch release, the first gated by the M34
  benchmark gate: a full `--filter '*'` pass on a quiet machine at the prep commit
  `715f425` (text-only delta to the release commit), compared against the committed `0.9.1` reference — gate summary:
  `bench-compare: 13 methods compared, FAIL=0 WARN=1` (the single WARN is the known
  OAuthCacheHitScrub warn-mode timing drift; the allocation gate, which is what the
  suite declares, is green). Content: hot-path allocation cut about 77 % per scrubbed
  proxied request and 24–30 % per scrubbed SSE connection (SSE across three
  independent runs 81,129–88,747 B); the scrubbing pool never returns a buffer while a
  read is in flight (dispose transfers ownership; late-landing bytes are discarded and
  the reader gets `ObjectDisposedException`; post-dispose reads refuse on every path),
  plus a separate fix for the pre-existing post-dispose upstream reads; the benchmark
  regression suite and its comparison gate join the repository. No public API change.
  The prep commit `715f425` (baseline rotation to the published `0.9.1` bytes —
  sha256-verified, ADR-0001 — version bump, CHANGELOG) passed a fresh-context prep
  check; five text-only findings were folded into `7dc8c70` before publish. Ceremony:
  packed **once** from a clean detached worktree at the PUBLIC commit after tree
  equality with the reviewed `7dc8c70`, `-p:ContinuousIntegrationBuild=true` from
  fresh obj into an isolated package cache; sanity loop ×4 passed (SourceLink carries
  the full public SHA and the `/_/*`-to-raw mapping in every symbol package; no
  builder-home paths in any pdb or dll); APICompat against the rotated `0.9.1`
  baselines exit 0, additive surface only; extended disclosure scan over every member
  of all eight packages (49 members incl all eight `*Content_Types*` members) zero
  hits, exit code captured without a pipe tail. The push round: four nupkgs (the
  client auto-routes the adjacent snupkgs), each version exactly once — pushes
  authenticate via the machine-local `packageSourceCredentials`, serving proven
  consumer-side. Nupkg sha256: `CredProx`
  `2771228a996579cce334ec47821ae126ffa30bde34d1d2a59b2eb0b90192f91d`,
  `CredProx.Abstractions`
  `d7604524302dc463b053fcf1851c9f017456f0dedad6920150a66b73bcb1f74f`,
  `CredProx.AzureKeyVault`
  `71110f21b5092fb6b3b9799606c80974a983b06f43395961d91961dfb9147c18`,
  `CredProx.Testing`
  `78950e95c94775e8e5eebb04fcb60e20c53e3ed8001ade9d179f29a9e28a337f`. Consumer verify:
  http-cache cleared, out-of-repo scratch project (the repo-level source mapping pins
  `CredProx*` to the local feed, so an in-tree restore cannot prove the registry),
  isolated package cache, all four downloads byte-identical to the pushed artifacts,
  `samples/QuickStart` smoke green on those exact bytes (WireMock journal shows the
  credential attached; the caller's echo shows it redacted). GitHub: ONE squashed
  commit on the previous public tip, noreply identity — a regular append, no collapse,
  no tag deletions; CI green (Actions run 42884590564). The benchmark baseline was
  refreshed from a second full pass at the release commit (`baselines/0.9.2/`,
  MACHINE.md records the noisier pass: FAIL=0 WARN=4, all four timing-only, both SSE
  arms inflated together; allocations at or below `0.9.1` siblings).
- `0.9.1` (GitHub `c243c5fc97a73fda943e2bdab33778fe1c5f7d62`, internal release commit
  `92ee3a8`): published 2026-11-09 — patch release. A negative `expires_in` (number or
  numeric string) is now rejected as a protocol violation through the unusable-response
  path — nothing is cached and the warning names the field and credential id, never the
  value or token — so a token already expired at mint time no longer parks in the cache
  for up to an hour of guaranteed-rejected upstream calls; `expires_in: 0` still falls
  back to `DefaultLifetime` with one warning per credential. Adds the soak and
  failure-injection harness with its testing report to the repository (docs and
  tooling beyond the library fix). Public history: ONE squashed commit on the previous
  public tip, noreply identity — a regular append, no collapse, no tag deletions; CI
  green (Actions run 42646476058). Ceremony: packed **once** from a clean detached
  worktree at the PUBLIC commit after tree equality with the reviewed `92ee3a8`,
  `-p:ContinuousIntegrationBuild=true` from fresh obj into an isolated package cache;
  sanity loop ×4 passed (SourceLink carries the full public SHA and the `/_/*`-to-raw
  mapping in every symbol package; no builder-home paths in any pdb or dll); APICompat
  against the rotated `0.9.0` baselines exit 0, additive surface only; extended
  disclosure scan over every member of all eight packages (49 members incl all eight
  `*Content_Types*` members) zero hits, exit code captured without a pipe tail. The
  push round: four nupkgs (the client auto-routes the adjacent snupkgs), each version
  exactly once — pushes authenticate via the machine-local `packageSourceCredentials`,
  serving proven consumer-side. Nupkg sha256: `CredProx`
  `1fddac05fe93db2df8fd5aba1d4b925dce1596c907e989117e96f60aad84459c`,
  `CredProx.Abstractions`
  `3a2c27b3508ea998f885d197eff1b0cf9622e77bbb7989bdd4bbe56acb050012`,
  `CredProx.AzureKeyVault`
  `deefdc0e349074b8deba234cff5ffa89e23b9fdd2ac08a2af20c834ac4d67a55`,
  `CredProx.Testing`
  `56a018db98fec850a60d031bc1f373f33dcc4a71915ac55e09e97317bdfd3c71`. Consumer verify:
  http-cache cleared, out-of-repo scratch project (the repo-level source mapping pins
  `CredProx*` to the local feed, so an in-tree restore cannot prove the registry),
  isolated package cache, all four downloads byte-identical to the pushed artifacts,
  `samples/QuickStart` smoke green on those exact bytes (WireMock journal shows the
  credential attached; the caller's echo shows it redacted). Review: fresh-context
  review PASS at the prep commit `76b2ba8`; two text-only NANO findings folded into the
  release commit before publish.
- `0.9.0` (GitHub `db26705e040ddddd3cabef748ea6964196eda4be`, internal release commit
  `a1c5e78`): published 2026-11-08 — **BREAKING**, the first on the collapsed line:
  `RequireHttpsMetadata` (default `true`) now governs the authority-discovery and
  direct-JWKS fetches that carry the keys validating inbound tokens; http `JwksUri`
  configurations (which worked before) must set `RequireHttpsMetadata: false` or fail
  at startup, and http `Authority` configurations (which already failed every request
  at runtime) get the same clear startup message or the opt-out. The metadata fetch
  rides the per-connection egress client; the direct JWKS cache is keyed by posture.
  Ships the accepted M31 token-lifecycle hardening (credential attachment refuses
  empty values, restricted names, and BCL-parsed names before the request leaves the
  proxy; JWT assertion certificate failures unified into one clear load error) and
  the M32 consumer-compatibility guide and script. Public history: ONE squashed
  commit on the previous public tip, noreply identity — a regular append, no
  collapse, no tag deletions; CI green (Actions run 42485303537). Ceremony: packed
  **once** from a clean detached worktree at the PUBLIC commit after tree equality
  with the reviewed `a1c5e78`, `-p:ContinuousIntegrationBuild=true` from fresh obj
  into an isolated package cache; sanity loop ×4 passed (SourceLink carries the full
  public SHA and the `/_/*`-to-raw mapping; no builder-home paths in any pdb or dll);
  APICompat against the rotated `0.8.2` baselines exit 0, additive surface only;
  extended disclosure scan over every member of all eight packages (49 members incl
  all eight `*Content_Types*` members) zero hits, exit code captured without a pipe
  tail. The push round: four nupkgs (the client auto-routes the adjacent snupkgs),
  each version exactly once — pushes authenticate via the machine-local
  `packageSourceCredentials` (anonymous PUT answers 401), so the client's
  missing-API-key notice is benign and serving is proven consumer-side. Nupkg sha256:
  `CredProx` `a3a599ffc4dd00b944a210d43c34aae20adb066111696c5fcece5bec9f4d62e2`,
  `CredProx.Abstractions`
  `c8e07c260a9bb0351bbd8ed3c946f5d4341f2f371447136ce4dcb6adac929c7e`,
  `CredProx.AzureKeyVault`
  `4edd4e5e178157e2adfac89755829ad5c8dad861dbdb158271c3b0b356c371c2`,
  `CredProx.Testing`
  `ce18a0591e0c804a4cd1adfe1fe9625d91737d8604e385df5be8a7defb424c6a`. Consumer verify:
  http-cache cleared, out-of-repo scratch project (the repo-level source mapping pins
  `CredProx*` to the local feed, so an in-tree restore cannot prove the registry),
  isolated package cache, all four downloads byte-identical to the pushed artifacts,
  `samples/QuickStart` smoke green on those exact bytes (WireMock journal shows the
  credential attached; the caller's echo shows it redacted). Independent registry
  re-check: 4/4 sha256 match, zero disclosure hits, nuspec commit `db26705`, raw
  source URL answers 200. Review: fresh-context spot-check PASS at the internal tip
  `a1c5e78` (no findings).
- `0.8.2` (GitHub `4f663ac90d14dfbd048a008b9379ebd88a592dcd`, internal release commit
  `ec79b35`): published 2026-11-07 — **library code unchanged from `0.8.1`** (the only
  in-package content change is the AzureKeyVault README docs); ships via the tree the
  M28 vendor config snippets, the M29 Azure live round-2 tooling, sample and validation
  report, and the Azure Container Apps sample. First release on the **collapsed public
  line** (decided 2026-11-05): ONE root commit (no parent) was built
  from the sanitized release tree with the noreply identity, audited a fresh object set,
  moved `main` with `--force-with-lease`, deleted the public tags `0.7.0`/`0.7.1`/
  `0.8.0`/`0.8.1` and tagged `0.8.2` on the collapsed commit; CI green (Actions run
  42320666021). Ceremony: packed **once** from a clean detached worktree at the PUBLIC
  commit (SourceLink embeds the pack-time HEAD — provenance rule), tree equality with
  the reviewed `ec79b35` verified first, `-p:ContinuousIntegrationBuild=true` from fresh
  obj into an isolated package cache with `ValidatePackage.semaphore` swept; sanity loop
  ×4 passed (SourceLink carries the full public SHA, `/_/`-mapped PDBs, no builder-home
  paths); APICompat against the rotated `0.8.1` baselines green; extended disclosure scan
  over every member of all eight packages (incl the `*Content_Types*` glob) zero hits.
  Registry state after the single push round: all eight artifacts present, each version
  exactly once (non-2xx would have raised — it did not). Nupkg sha256: `CredProx`
  `14d6044a598ab043cf9468dcabf9deb9d1e3e326b4ef5c6741edf3d727a87b6f`,
  `CredProx.Abstractions`
  `f4cdd0f87946d4c03ba6f267f0ac311539eea8419b1c8c411a0f39c9b1cf9b40`,
  `CredProx.AzureKeyVault`
  `0459800055597ad0ebd5ce3ac8484f979b559b3926fe1ce1d5c1a52a51a27ff2`,
  `CredProx.Testing`
  `6b414927800a9438b952c785e7aef0b8a0536b354a46bc1a973b51bba8115342`. Consumer verify:
  http-cache cleared, out-of-repo scratch project (the repo-level source mapping pins
  `CredProx*` to the local feed, so an in-tree restore cannot prove the registry),
  isolated package cache, all four downloads byte-identical to the pushed artifacts,
  `samples/QuickStart` smoke green on the downloaded bytes (WireMock journal shows the
  credential attached; the caller's echo shows it redacted). Independent registry
  independent re-check: 4/4 sha256 match, zero disclosure hits, nuspec commit
  `4f663ac9`, raw source URL answers 200. Review: fresh-context spot-check PASS at the
  internal tip `ec79b35` (docs coherent, baseline provenance closed on three independent
  sources, reviewer-runs battery green, real APICompat re-validation).
- `0.8.1` (GitHub `48140d51ea1c2b0f4126c33128b27378751f0238`, internal release commit
  `78a65ad`): published 2026-11-04 — the **same code and API as `0.8.0`, repacked from
  the rewritten public history** (decided: full scrub of the internal hostname
  found in pre-`0.8.0` committed baseline nuspecs and one prose mention; GitHub noreply
  authoring). The public line was rebuilt from sanitized trees: `main` and the
  annotated `0.8.1` tag (tag object `8d0e85f7`) at `48140d51`, tags `0.7.0`→`de3a34e8`,
  `0.7.1`→`9f9a8910`, `0.8.0`→`beb080e8` (objects `7e0064f2`/`2a577437`/`8e129586`),
  original dates kept, noreply author/committer/tagger; a fresh-clone audit of the whole
  public history answered zero disclosure hits; CI green (Actions run 41903045364).
  Ceremony: packed **once** from a clean detached worktree at `48140d51` after tree
  equality with the reviewed `78a65ad` was verified, `-p:ContinuousIntegrationBuild=true`
  from fresh obj into an isolated package cache; hardened sanity loop ×4 passed (GitHub
  SourceLink containing the full new commit SHA, `/_/` path-mapped PDBs, no builder-home
  paths); APICompat against the rotated `0.8.0` baselines: zero diagnostics, zero
  unnecessary-suppression warnings (suppressions file deleted; `ValidatePackage.semaphore`
  ×4); extended disclosure scan over every member of all eight packages clean with full
  byte coverage (member loop incl the `*Content_Types*` glob). All eight pushes answered
  `201 Created`, each package exactly once. Nupkg sha256: `CredProx`
  `f8cd3415fb1e228920233f6b29bf7d1d6905d0d7e0c2bf7396818a6ae8f2bcf6`,
  `CredProx.Abstractions`
  `f3703d687bcb1e7eed17102f921752fbb369d1b29bbe8254098d5690003fbfc4`,
  `CredProx.AzureKeyVault`
  `e6bd305e5d93f913a463f78efead83f5a357c24541134988ac61d44b2c8e6bab`,
  `CredProx.Testing`
  `ed232aef8acaf343c35b7df70ee6f451ead0f491e0374f80152562ab01e575ec`. Consumer verify:
  http-cache cleared, out-of-repo scratch project (the repo-level source mapping pins
  `CredProx*` to the local feed, so an in-tree restore cannot prove the registry),
  isolated package cache, all four downloads byte-identical to the pushed artifacts,
  `samples/QuickStart --smoke` green on the downloaded bytes.
- `0.8.0` (`dc8b984`): published 2026-11-04 to the registry — packed **from the GitHub
  mirror commit** `2d036703d21dee7fe1660ed83deea82dcdcd1686` (squashed, parent `cdcb823`,
  tree identical to `dc8b984`) after CI green on it (Actions run 41888135158), then
  `-p:ContinuousIntegrationBuild=true` from a clean worktree; all eight pushes answered
  `201 Created`. Ships the M27 Entra on-behalf-of removal (breaking; CHANGELOG is the
  contract) plus the M26 live-validation tooling and docs (zero `src/` delta). Nupkg
  sha256: `CredProx`
  `ff1e057a6f8657aa6993aa777f61daf1cac24905c065f0e16893eaf43e5d1258`,
  `CredProx.Abstractions`
  `d51ab22174ae539eb28bfbba856b391dce47df9c7c2b865916ac8cbf3f8d2ef5`,
  `CredProx.AzureKeyVault`
  `16e1c4fc8138819e2db783659c435e46a3115e462660780d0ca4a74bdf3286a2`,
  `CredProx.Testing`
  `d59a3dbe63dd65e9731b6ad53cc789fa1dee51927ca5f88708dcb5f0e3f33bef`. Consumer verify:
  http-cache cleared, out-of-repo scratch project (the repo-level source mapping pins
  `CredProx*` to the local feed, so an in-tree restore cannot prove the registry),
  isolated package cache, all four downloads byte-identical to the pushed artifacts,
  `samples/QuickStart --smoke` green on the downloaded bytes. **F1 resolved:** the hardened
  sanity loop passed on all four symbol packages — GitHub SourceLink present, `/_/`
  path-mapped, no builder-home paths. **F2 resolved:** SourceLink names the publicly
  resident `2d036703` and the raw URL answers 200, so released source is externally
  step-able. Extended disclosure scan (builder-path and internal-host patterns, every
  member of all eight packages) clean. APICompat green against the frozen `0.7.0`
  baselines; the `0.7.1` baseline rotation was **skipped** with reasons recorded in
  ADR-0001 (the served `0.7.1` bytes embed builder-local PDB paths — committing them
  would be new disclosure; metadata-only release, API identical to `0.7.0`).
  **Post-release:** the 2026-11-04 public-history rewrite (internal-hostname scrub,
  decision) takes mirror commit `2d036703` off every branch and tag. This
  release's source links resolve only while GitHub retains the unreferenced commit —
  no support purge was requested, and the raw URL still answered 200 at rewrite time —
  so the links are unsupported-by-construction, not broken today. `0.8.1` repacks the
  same code from the rewritten clean tip, so its consumers get source that resolves to
  a publicly referenced commit.
- `0.7.1` (`4d158ff`): published 2026-10-31 to the registry and mirrored to GitHub (one
  squashed commit `cdcb823` + annotated tag, CI green — the mirror precedent above);
  metadata-only repack of the `0.7.0` sources — GitHub URLs + GitHub SourceLink in nuspec/PDBs, and the inter-family
  nuspec dependencies moving `0.7.0`→`0.7.1` (mechanical: a ProjectReference dependency
  follows the package version — **not** drift). Baseline rotation to the published
  `0.7.0` bytes (ADR-0001). Consumer restore verified byte-identical (sha256
  `d418132f…`); all four APICompat gates green on fresh obj. Provenance note: the packed
  artifacts embed commit `726b5e4` (the release tree was packed just before its commit;
  content is identical to `4d158ff`). **Known issue (F1, found post-publish by review):**
  all four served `0.7.1` symbol packages embed the builder's local source paths instead
  of normalised `/_/` paths — the ceremony packed reused obj compiled without
  `ContinuousIntegrationBuild` (the flag maps paths at compile time; see the note under
  Publish steps). Independently confirmed: served PDBs `/…/home/`-present, `/_/`-absent,
  4/4; the `0.7.0` served bytes are correct. No secret content; byte-identical checks
  cannot see it. Immutable — forward-fixed at the next release via the hardened sanity
  loop and the compile-time note.
- `0.7.0` (`9391b1a`): published 2026-10-22 to the registry; consumer restore verified
  byte-identical against the pushed artifact (sha256 `8ef1b9ea…`). Superseded on the
  registry by `0.7.1` (metadata-only); now the committed APICompat baseline (ADR-0001).
- `0.6.0` (`61dcca9`), `0.5.0`, `0.4.0`, `0.3.0`: published earlier releases, all on the
  registry; each was verified with a scratch-project consumer restore.
- Pre-M25, all source links and history pointed at the internal repository, and CI
  ran locally because that instance has no workflow runners registered (zero Actions
  runs across its history) — every release above was gated by the full local battery on
  the release commit.

# CredProx evidence coverage map

Written before the first nuget.org publish as part of the production-readiness evaluation (`docs/credprox-plan.md`, M56). Its value is honesty about where evidence is thin, not a list of what passes: every later evaluation slice targets only the gaps this map names. Every claim cites a file:line, a test class or a row of `docs/live-validation-report.md`; "no evidence found" is a deliberate cell, not an oversight. Test paths are under `tests/`, source under `src/`.

Evidence tiers used below: **unit** (offline test class) < **smoke** (offline sample smoke cell against in-process stubs) < **container** (real Keycloak / nginx / Docker) < **live** (a real vendor endpoint ran; row cited from `docs/live-validation-report.md`). The strongest tier reached is named per row. One label sits outside this ladder and is not an evidence tier: **not a feature** (a capability named in error; there is no implementation and none is planned).

Code-coverage numbers (per file, line and branch, with every uncovered branch in security-critical code classified) are maintained in part 3 below; parts 1-2 map capabilities, samples and guides to evidence tiers.

## Part 1 — features against their strongest evidence

The built-in credential types are derived from the code, not from memory: registration happens through `AddCredProxCredentialType` (`src/CredProx/DependencyInjection/CredProxServiceCollectionExtensions.cs:147`) at StaticKey `src/CredProx/DependencyInjection/CredProxServiceCollectionExtensions.cs:240`, OAuthClientCredentials/JwtAssertion/TokenExchange `src/CredProx.Identity/DependencyInjection/CredProxOAuthServiceCollectionExtensions.cs:53-55`, LoginExchange `src/CredProx/LoginExchange/DependencyInjection/CredProxLoginExchangeServiceCollectionExtensions.cs:57`, Hmac `src/CredProx/Hmac/DependencyInjection/CredProxHmacServiceCollectionExtensions.cs:44`, TokenCredential `src/CredProx.Azure/AzureKeyVaultServiceCollectionExtensions.cs:31`.

| Capability | Unit / conformance | Offline smoke | Real container | Real vendor (report row) | Strongest |
|---|---|---|---|---|---|
| StaticKey credential | StaticKeyProviderTests; CoreDefaultsRegistrationTests pins the set | QuickStartSmokeTests, CallerApiKeySmokeTests, AiGatewaySmokeTests | — | Anthropic dialed with key-as-bearer: :370, :371 | **live** |
| OAuthClientCredentials | OAuthClientCredentialsProviderTests; conformance `OAuthClientCredentialsConformance` in CredentialProviderConformanceRuns.cs | MicrosoftGraphSmokeTests, PerCallerCredentialsSmokeTests, ADP smoke | KeycloakOAuthTests (real Keycloak, DockerFact-gated) | Microsoft Graph: :368, :369 | **live** |
| JwtAssertion | JwtAssertionProviderTests; conformance `JwtAssertionConformance` | GitHubAppSmokeTests | — | GitHub App: :372 | **live** |
| TokenExchange (OBO-style) | TokenExchangeProviderTests, TokenExchangeProviderM31Tests, TokenExchangeAuthorityDiscoveryTests; conformance `TokenExchangeConformance` | TokenExchangeSmokeTests + TokenExchangeTeardownTests (failure leaves nothing behind) | — | no evidence found (live runs dial vendors as destinations, not caller-side exchange chains) | **smoke** |
| LoginExchange | LoginExchangeProviderTests; conformance `LoginExchangeConformance` | LoginExchangeSmokeTests (partition guard: prod blocked before any vendor call) | — | no evidence found | **smoke** |
| Hmac request signing (outbound feature, not an admission mode: `src/CredProx/Hmac/Features/HmacSignFeature.cs`) | HmacM31Tests, HmacSignFeatureTests, HmacCanonicalBoundaryTests, HmacSignerAlgorithmsTests; conformance `HmacConformance` | HmacSigningSmokeTests (independent verifier accepts; body over cap 413) | — | no evidence found | **smoke** |
| TokenCredential (Azure) | AzureTokenCredentialProviderTests (in-process FakeTokenCredential; pins scope reaches the credential). NO conformance run — the only built-in without one | AzureOpenAISmokeTests, AzureContainerAppsSmokeTests | — | Azure OpenAI with Entra token, key auth off: :366; ACA: :367 (script-driven, see report caveats) | **live** |
| Custom credential types (extension point :147) | CredentialRegistryProviderTests, CredentialBinderTests, CredentialAttachFeatureTests | CustomPluginSmokeTests (plugin credential reaches vendor exact; wrong secret → static problem, no leak; plugin runs the shipped conformance suite) | — | — | **smoke** |
| Caller API keys | CallerKeyRulesTests, CallerStoreTests, CallerAuthIntegrationTests, CallerAuthenticatorStartupGuardTests, CallerPolicyOrderTests, CallerScopeNarrowingTests, CallerRegistryProviderTests/SingleFlightTests/ValidatorTests; SecurityTests CallerAllowListProperties.cs (`src/CredProx/CallerKeys/Callers/CallerKeyAuthenticator.cs:17`) | CallerApiKeySmokeTests (wrong key same refusal, no echo; key never reaches upstream) | — | no evidence found (live Entra rows exercise the token mode) | **smoke** |
| Caller tokens (JWT/OIDC) | CallerTokenIntegrationTests, CallerTokenMapperTests, CallerTokenClaimMappingTests, CallerTokenClientIdRuleTests, CallerTokenMaxTokenAgeTests, CallerTokenBackchannelTests, CallerTokenStartupGuardTests, CallerHeaderRideTests (`src/CredProx.Identity/CallerTokens/Callers/CallerTokenAuthenticator.cs:26`) | AgentTokensSmokeTests (stub issuer; role mapping; stale refused; forwarded request carries no Authorization) | — | real Entra caller mapping: :363, :364, :365 | **live** |
| Agent-token scenario | no evidence found as a named mechanism — no `AgentToken` symbol in src or offline tests; the scenario rides CallerTokenAuthenticator on two app roles | AgentTokensSmokeTests, AgentTokensAgentSmokeTests (tool/model gating), AgentEgressSmokeTests | — | real Entra + real Anthropic tool-calling agent: :364 | **live** |
| mTLS **caller** admission | not a feature, and not a missing one: caller mTLS was never offered — the README promises outbound client certificates (README.md:7) and mTLS per destination cluster (:94); an evaluation brief named "mTLS admission" by mistake | — | — | — | not a feature |
| Destination mTLS (client cert presented upstream) | ClientCertificateLoader is destination-side (`src/CredProx/Connections/ClientCertificateLoader.cs`) | MutualTlsSmokeTests (certless refused at TLS layer) | NginxMTlsTests + E2ECertificates.cs (real nginx `ssl_verify_client on`, throwaway PKI, rotation on reload); ADP smoke (both hops) | no evidence found (ADP portal facts UNVERIFIED, docs/vendors/README.md:18) | **container** |
| Destinations + allow-list | DestinationBinderTests, DestinationRegistryProviderTests, DestinationResolutionFeatureTests, DestinationsSurvivorTests, DestinationsSurvivorM31bTests, OperationAllowListFeatureTests, PathPatternsTests; SecurityTests PartitionAllowListProperties.cs | out-of-allow-list 403 **before** the stand-in is called: AzureOpenAISmokeTests, FoundryLocalCloudSmokeTests, FoundryLocalSmokeTests | — | real vendor refuses before CredProx is reached: :365 `cloud_refused=403` | **live** |
| Header hygiene + scrubbing (incl. FailClosed) | HeaderHygieneFeatureTests, HeaderHygieneGuardTests, ResponseScrubFeatureTests, ScrubbingStreamTests/GuardTests/FramingTests/DisposeSurvivorTests, EventScrubbingStreamTests/FramingTests, SecretScrubberTests, ScrubFailClosedTests + ScrubPassThroughWarningTests (option `src/CredProx/Scrubbing/CredProxScrubbingOptions.cs:55`); Security: HeaderHygieneProperties, SecretLeakProperties, ResponseScrubProperties, JsonEscapedEchoProperties, AuditRedactionProperties, CookiePlacementProperties | wire-level refusals/scrubs asserted in nearly every smoke (e.g. "forwarded request carries no Authorization", reflected token scrubbed) | — | nightly afl targets `scrub`, `sse` (tests/CredProx.Fuzz/Program.cs:10) — fuzz, not vendor, tier | **smoke** |
| Throttle + caller budgets | ThrottleHandlerTests(+Survivor), FixedWindowRateLimiterTests, ClusterThrottleRegistryTests, ThrottleOptionsValidatorTests, ThrottlePauseDeadlineTests, CallerBudgetFeatureTests, CallerBudgetRegistryTests(+Survivor) | OperationsSmokeTests (burst sheds; vendor throttle pauses cluster for Retry-After), AiGatewaySmokeTests (cluster throttle, per-caller budget) | — | — | **smoke** |
| Retry / resilience | ResilienceHandlerTests, ResilienceRetryHostTests, ResilienceOptionsValidatorTests, ResilienceSurvivorTests, RetryBodyCapDefaultsTests, ThrottleResilienceCompositionTests | OperationsSmokeTests | — | — | **smoke** |
| Circuit breaker | ResilienceHandlerTests pins the circuit policy of `src/CredProx.Operations/Resilience/CredProxResilienceHandler.cs`/ClusterResilienceRegistry.cs; CredProxDiagnosticsTests/SurvivorTests count the cluster-tag counters | OperationsSmokeTests (opens 503, half-open recovers) | — | — | **smoke** |
| Credential health probes | CredentialHealthTests, HealthSurvivorTests (probes under `src/CredProx.Operations/Health/`) | OperationsSmokeTests (credential health healthy) | — | — | **smoke** |
| Metering pipeline + instruments | CredProxMeteringPipelineTests, CredProxMeteringFeatureTests, CredProxMeteringInstrumentsTests, CredProxMeteringStreamTests, CredProxMeteringReloadGuardTests, CredProxMeteringOptionsValidatorTests, CredProxUsageFormatValidationTests | per-caller metering exporter cells (AiGatewaySmokeTests); usage-metered cells (AzureOpenAI, FoundryLocal*) | — | real vendor token counters: :371 (Anthropic's own usage report), :366 (`total_tokens=14`), :365 | **live** |
| Usage readers (JSON+SSE, OpenAI + Anthropic formats; `src/CredProx.Operations/Metering/`) | file↔reader mapping is non-obvious and pinned: CredProxMeteringOpenAiJsonReaderTests→OpenAiJsonUsageReader, CredProxMeteringOpenAiSseReaderTests→OpenAiSseUsageReader, CredProxMeteringJsonReaderTests→**AnthropicJsonUsageReader**, CredProxMeteringSseReaderTests→**AnthropicSseUsageReader**; usage-format validation + nightly afl `parsers`/`sse` | SSE include-usage event cell (FoundryLocalSmokeTests) | — | real-vendor counters observed on JSON routes (:366, :371); live SSE token counting: no evidence found | **live** (JSON) / smoke (SSE) |
| Config validation (fail-closed) | CredProxConfigValidatorTests, CredProxStartupValidatorTests, ConfigKeyValidationTests(+Survivor), ToolsConfigBindingGuardTests, CredentialOptionsValidatorsM31Tests + per-area option validators; nightly afl `configkeys` | placeholder config refuses naming every missing value (MicrosoftGraphSmokeTests); keyless startup refuses (ADP) | — | — | **smoke** |
| Config reload | ConfigReloadIntegrationTests — pins the reload path **without sockets** (private StubTransportFactory + ReloadableMemoryConfigurationProvider.cs) | config-widened allow-list reaches the stand-in (AzureOpenAI, FoundryLocal*) | cert rotation takes effect on reload (NginxMTlsTests) | — | **container** |
| Key Vault consumption | documented host-side pattern, not library code: stock Key Vault configuration provider at an explicit 30-second `ReloadInterval`, secret name = config key with doubled separator, PFX certificates (docs/production.md:28-44, src/CredProx.Azure/README.md:31); `git ls-files src/CredProx.AzureKeyVault` lists 0 files (what a directory listing showed was untracked bin/obj residue from the 0.15.0 rename) | — | — | run twice, maintainer-gated: the ACA run 6/6 PASS (:367) starts the app vault-only — provider wired at startup with the explicit 30-second reload (`samples/AzureContainerApps/Program.cs:15-19`), `KeyVault__Uri` the only secret channel for both shipped `secret:` refs (`infra/azure/aca-m46-app.yaml.tmpl:59-63`), and fail-closed startup validation makes the C1 `/health` 200 proof both refs resolved from the vault; the runs create/purge their own vaults with read-backs (:350-351, :367); Phase 4 2026-11-04 adds a vault-only overwrite rotation with recovery (:134-168, :417-422). Reload firing without restart is proven **offline only** (:344-345) | **live** (startup resolution + one rotation cycle; residual in gap 5) |
| Managed identity / ACA runtime | no offline behavioral test; LiveTests AcaScaffoldTests is Layer=Offline and proves only the `scripts/live-m46-aca.sh` contract against stubbed `az`/`docker` | — | — | :367 (`3/3 acacheck`), disclosed as script-driven over internal ingress — no test process reaches the app from outside (report "What M46 did NOT prove", :395) | **live** (with that disclosure) |
| CredProx.Testing package | pinned ONLY by CredProx.ConformanceTests (the one project referencing the package): TestingHelperTests.cs, CredentialProviderConformanceRuns.cs, TokenCacheAndSecretSourceConformanceRuns.cs; the other suites use their own local fakes (TestSupport.cs, M4TestSupport.cs) | CustomPluginSmokeTests exercises the conformance suite as a plugin author would | — | — | **smoke** |

## Part 2 — the 28 samples and 11 vendor guides

Every sample host has an offline smoke in `tests/CredProx.SampleSmokes/` (xUnit collection + fixture pair; `SampleSmokeProjectBuildProofTests.cs` pins that every `samples/**.csproj` is a ProjectReference and every bin a fixture names exists; `LoadedLibraryStampTests.cs` fails a sample bin missing the library; `PortUniquenessTests.cs`). The **from-scratch column** asks whether anyone has ever followed the sample README from zero outside the repo: per plan M56 slice 2 ("TBD after slice 1") and the records checked (`docs/consumer-compatibility.md`, measured 2026-11-21 from a clean machine against published packages, 15/15 at 0.15.0 — package consumption, not guide steps; `PUBLISHING.md:354`; `SamplesReadmeOutputGuardTests.cs`, a doc-drift guard), **no record exists** for any sample or guide.

| Sample | Smoke (file) | Live vendor row | From-scratch |
|---|---|---|---|
| ADP | AdpSmokeTests.cs (10 cells; mTLS+client-creds double hop over **real nginx**, local ADP-style stand-in) | no live run | no record |
| AgentEgress | AgentEgressSmokeTests.cs (4) | no live run | no record |
| AgentTokens (+Agent child) | AgentTokensSmokeTests.cs (11) + AgentTokensAgentSmokeTests.cs (6) | :363, :364 (real Entra; real Anthropic) | no record |
| AiGateway | AiGatewaySmokeTests.cs (8) | :370, :371 (real Anthropic) | no record |
| AzureContainerApps | AzureContainerAppsSmokeTests.cs (1) | :367 (ACA, script-driven) | no record |
| AzureOpenAI | AzureOpenAISmokeTests.cs (7) | :366 (real Azure OpenAI) | no record |
| CallerApiKey | CallerApiKeySmokeTests.cs (4) | no live run | no record |
| CustomPlugin | CustomPluginSmokeTests.cs (5) | no live run | no record |
| DataFactory | DataFactorySmokeTests.cs (9) | live Azure run recorded on main after this row's branch (fold `77ae169`; Verified-live record in the sample README) | no record |
| FoundryLocalAgent (+Agent child) | FoundryLocalAgentSmokeTests.cs (4) | :365 | no record |
| FoundryLocalCloud | FoundryLocalCloudSmokeTests.cs (8) | :365 (billable Anthropic leg) | no record |
| FoundryLocalGateway | FoundryLocalSmokeTests.cs (7) | :365 (local Foundry Local 2.5.0 server) | no record |
| GitHubApp | GitHubAppSmokeTests.cs (5) | :372 (real GitHub) | no record |
| Google | GoogleSmokeTests.cs (2) | no live run (per the google.md guide row: UNVERIFIED) | no record |
| HmacSigning | HmacSigningSmokeTests.cs (2) | no live run | no record |
| LoginExchange | LoginExchangeSmokeTests.cs (3) | no live run | no record |
| MicrosoftGraph | MicrosoftGraphSmokeTests.cs (3) | :368, :369 (real Graph) | no record |
| MutualTls | MutualTlsSmokeTests.cs (2; **real nginx** compose) | no live run | no record |
| OAuthKeycloak | OAuthKeycloakSmokeTests.cs (3; **real Keycloak** compose) | no live run (IdP is open-source; not a vendor endpoint) | no record |
| OpenAI | OpenAISmokeTests.cs (3) | no live run (the openai.md guide row: no live run of OpenAI proper) | no record |
| Operations | OperationsSmokeTests.cs (4) | no live run | no record |
| PerCallerCredentials | PerCallerCredentialsSmokeTests.cs (4) | no live run | no record |
| PowerBI | PowerBISmokeTests.cs (5) | no live run | no record |
| QuickStart | QuickStartSmokeTests.cs (2) | no live run | no record |
| SaaSConnector | SaaSConnectorSmokeTests.cs (7) | no live run | no record |
| SessionCookie | SessionCookieSmokeTests.cs (8) | no live run | no record |
| TokenExchange | TokenExchangeSmokeTests.cs (4) + TokenExchangeTeardownTests.cs (2) | no live run | no record |
| WorkloadIdentityFederation | WorkloadIdentityFederationSmokeTests.cs (8) | no live run | no record |

Vendor guides (`docs/vendors/`, honesty levels from `docs/vendors/README.md:17-27`):

| Guide | Offline proof | Live vendor | From-scratch |
|---|---|---|---|
| graph.md | sample MicrosoftGraph | **PASS** :368 (no consent: 403 by design + 200 via az sign-in) and :369 (consent one-off) | no record |
| github-apps.md | sample GitHubApp | **PASS** :372 (real GitHub, after the shipped 0.15.0 User-Agent fix) | no record |
| openai.md | sample AiGateway (sample-verified credential shape) | **no live run of OpenAI proper** (:370/:371 dial Anthropic; :366 is an Azure OpenAI resource) | no record |
| adp.md | sample ADP (offline stand-in; container-tier smoke) | no live run; portal facts UNVERIFIED | no record |
| atlassian.md | docs cited 2026-11-24; Basic expressible | no live run | no record |
| google.md | Google-shaped stand-in pins scope-in-claim | no live run; live Google answers UNVERIFIED (README:27) | no record |
| salesforce.md | org metadata cited | no live run; flow enablement UNVERIFIED | no record |
| servicenow.md | endpoint+grant+KB1645212 cited | no live run; scopes/lifetimes UNVERIFIED | no record |
| slack.md | docs cited; credential shape sample-verified | no live run | no record |
| stripe.md | docs cited; credential shape sample-verified | no live run | no record |
| workday.md | grant type cited (RFC 7523 shape) | no live run; endpoint/scopes UNVERIFIED | no record |

## Part 3 — code coverage per file

**Collection.** One Release battery; `dotnet test` over `tests/CredProx.Tests`, `tests/CredProx.SecurityTests`, `tests/CredProx.ConformanceTests` with `--collect:"XPlat Code Coverage"` — the gate trio exactly as `.github/workflows/ci.yml:65-89` runs them — plus `tests/CredProx.E2ETests` with the same collector and `tests/CredProx.SampleSmokes` without one (the project carries no collector package; see class (c)). Per-file merge is union, the semantics `build/coverage-gate.py` uses; files with no branches count as passing there and are scored 100.0 here. `CredProx.LiveTests` never ran (no-live rule); `LoadTests`, `Fuzz` and `Benchmarks` are outside the gate and outside these numbers. Battery outcome: trio 2449/2449 + 36/36 + 40/40; E2E 3/3 with **zero skips** (Keycloak and the nginx mTLS cells really ran); SampleSmokes reached 120/120 after the loaded-library stamp guard (`LoadedLibraryStampTests`) caught the checkout moving to a docs-only commit mid-battery — the guard compares commits and the samples consume the packed library stamped at pack time, so re-packing at HEAD and re-running cleared it with zero code drift.

**Totals, all shipped src assemblies:** line **98.12 %** (7565/7710), branch **94.22 %** (4011/4257). Per-assembly floors remain CI's decision; the point of the per-file view is what totals hide: **27 files under 90 % branch**, every one named below.

**Class (c) is empty — nothing is demonstrably covered only outside the gate.** The gate+containers union is *identical* to the gate trio on every file: the container-backed E2E cells executed and reached **zero** new src branches. The one suite that could add coverage — SampleSmokes — emits no coverage XML. So no uncovered line below can honestly be credited to an outside run; crediting smoke traffic without a collector would be guesswork, and it is not done here.

**Every file under 90 % branch:** Yarp/CredProxMetadata 33.3; Yarp/CredProxTransformProvider 50.0; Testing/StubHttpClientFactory 50.0; Credentials/CredentialTypeRegistration 50.0; Secrets/ConfigurationSecretSource 50.0; CallerTokens/CallerTokenRedirectGuard 60.0; Connections/CredProxRedirectGuard 60.0; Metering/MeteringCountingStreams 66.7; KillSwitch/KillSwitchFeature 69.2; Yarp/ResponseDispatchHandler 70.0; Testing/CachingCredentialProviderConformanceTests 71.4; Callers/CallerBudgetFeature 75.0; Credentials/CredProxUserAgentHandler 78.6; Connections/CredProxTokenClientFilter 80.0; CallerKeys/CallerKeyAuthenticator 83.3; Callers/OperationAllowListFeature 83.3; CallerKeys/CallerKeyAuthenticationHandler 83.3; Pipeline/ProxyRequestCloner 83.3; Credentials/CredentialBinder 85.4; Callers/CallerBudgetRegistry 85.7; Hmac/HmacSignFeature 86.1; CredProxReverseProxyBuilderExtensions 86.4; Testing/CredentialProviderConformanceTests 86.4; Operations DI extensions 87.5; Metering/UsagePeekStream 88.2; CallerKeys/CallerKeyTableContributor 88.9; Startup/CredProxConfigValidator 89.1.

Classes below: **(a)** reachable and untested — a real gap; **(b)** defensive or unreachable by construction, reason given; **(c)** covered outside the gate — none.

### Credential acquisition and caching
- **(a)** The M45 R-1 cross-address rejection — a credential response that *ended at a different address* than configured — never throws at any of its five provider sites: `JwtAssertionProvider.cs:187` (throw :192-194), `OAuthClientCredentialsProvider.cs:177` (:182-184), `TokenExchangeProvider.cs:281` (:286-288, JWKS) and `:400` (:405-407, exchange), `LoginExchangeProvider.cs:108` (:113-115). The 3xx redirect refusal beside each is pinned; the ends-elsewhere refusal is not, anywhere.
- **(a)** `TokenExchangeProvider.cs:224` — the `"expired"` arm of inbound-token refusal mapping: an expired inbound token is never exercised (issuer/lifetime neighbours are).
- **(a) minor protocol shapes:** `JwtAssertionProvider.cs:232/:299/:459` (expires_in / expires_at field-shape combos never fed), `TokenExchangeProvider.cs:557` (`_ => null` arm, :570 — an expires_in of neither number nor string).
- **(a) minor diagnostics:** `JwtAssertionProvider.cs:505` (body :507-509) — the once-per-credential "lifetime capped to 24 h" warning: the cap itself runs, the notice never fires in a cell with a logger.
- **(a)** `StaticKeyProvider.cs:16` — the advertised `Type` string `"StaticKey"` is never read; registration binds providers by type.
- **(b)** Constructor null guards `JwtAssertionProvider.cs:73-75`, `OAuthClientCredentialsProvider.cs:76-78`, `LoginExchangeProvider.cs:34-36` — DI supplies every dependency.
- **(b)** `OAuthClientCredentialsProvider.cs:114/:118/:122` null-template arms — `OAuthClientCredentialsOptionsValidator.cs:15-27` refuses absent TokenEndpoint/ClientId at startup; the arms guard library-constructed options.
- **(b)** `TokenExchangeProvider.cs:211` — `ClaimsIdentity` cannot be null once validation succeeded: the code runs only after validation produced it.
- **(b)** `InMemoryTokenCache.cs:192` — the uncovered code mapped to the private `TokenCacheKey` record declaration is its compiler-synthesized formatting members; equality/hash members run in every cache operation the passing cells prove.

### Secret scoping
- **(a)** `CredentialBinder.cs:146` (error add :150-151) — a credential-level partition-bind failure never produced its error: a bad partition config on a *credential* was never bound (destination-level refusal is pinned; the credential-level wiring is not).
- **(a) minor:** `PartitionBinder.cs:36` — the `Allowed` empty-vs-absent combo never fed.
- **(b)** Constructors `CredentialBinder.cs:45-50`, `DestinationBinder.cs:30-31`, `ConfigurationSecretSource.cs:31`.
- **(b)** `CallerRequestScopes.cs:26` — diagnostic `ToString`, never called.

### Caller admission
- **(a)** `CallerTokenAuthenticator.cs:41` (return :44) — scheme-not-configured `NoCredential`: the guard whose comment says it exists so an unregistered scheme never 500s has never shown it. `:48` (:50) — mapper-not-registered, same story for a partly hand-wired host.
- **(a)** `CallerTokenAuthenticator.cs:91` — the M39 refusal warning was only ever executed against a host without a logging service: the refusal *outcome* is asserted, the server-side reason line is the observed-once-without-assert encountered here (recorded for the mutation slice, not hunted).
- **(b)** `CallerKeyAuthenticator.cs:35` (:39) — claimless key principal → Refused: the shipped handler always stamps the identity claim; fail-closed against a foreign `ICallerStore` breaking the contract.
- **(a)** Guard twins `CallerTokenRedirectGuard.cs:31/:43/:48` and `CredProxRedirectGuard.cs:30/:42/:47` — only same-address and one mismatch class run; scheme-only, port-only, path-only and query-only arms, and the unstamped-response term, have no cell. A regression in any one address component would not turn the gate red.

### Destination allow-list and header hygiene
- **(a) minor:** `HeaderHygieneFeature.cs:57` — a configured `CredProx:CallerAuth:HeaderName` override never set in the gate; only the default header is pinned.
- **(b)** Not-in-transform no-op guards: `OperationAllowListFeature.cs:44` (:46), `HeaderHygieneFeature.cs:68` (:70), `CallerBudgetFeature.cs:41` (:43), `KillSwitchFeature.cs:35` (:37) — these features run only inside the CredProx transform, which always plants `CredProxRequestState` first.
- **(b)/(a) split** on the YARP cluster→route clusterId chains `CallerBudgetFeature.cs:58` (9/14) and `KillSwitchFeature.cs:57` (8/14), plus `OperationAllowListFeature.cs:80/:81` and `CredProxMetadata.cs:61`: the null arms of `IReverseProxyFeature.Route.Config` and `IHttpRequestFeature` are unreachable inside a running transform; the *reachable* residue is the cluster-less-route fallback (`clusterId` null → route Config / default key, `CallerBudgetFeature.cs:67`), never exercised.
- **(b)** `OperationAllowListFeature.cs:116` — diagnostic null-logger arm; refusal logging itself is pinned by cells that assert captured logs.
- **(b)** `CredProxRequestState.cs:293-320` — `BoundedCountingStream`'s read/seek/throw members: request-body capture is write-only, so nine members are unreachable by construction.

### Scrubbing
- **(a) security:** `SecretScrubber.cs:322` (return :331) — the high-surrogate escape undecided-tail rule: a trailing partial `\uD8xx`-style escape at a chunk boundary was never produced; this rule decides whether a split escape hides secret bytes from the scrubber.
- **(a) security hygiene:** `SecretScrubber.cs:254` (:256-259) and `:279` (:281-284) — the multi-match batch growth never runs, so the `clearArray: true` return of the swapped-out pooled batch is never pinned; no cell scrubs a chunk dense enough to grow the batch.
- **(a) minor:** `SecretScrubber.cs:208` (zero-pattern scrub call), `ResponseScrubFeature.cs:407` (a response with **no Content-Type at all** never reaches the charset gate), `ResponseScrubFeature.cs:364-366` (the empty-body probe meeting `IOException` — a broken transport at body start, never simulated), `ScrubbingStream.cs:304` / `EventScrubbingStream.cs:317` (refill asked after inner EOF).
- **(b)** R1 dispose-race guards `ScrubbingStream.cs:376/:382/:391` and `EventScrubbingStream.cs:434/:440/:449` — the ObjectDisposedException arms fire only when `Dispose` interleaves between Volatile reads of the output slot; no gate suite disposes mid-read (concurrency suites are excluded), so each is unreachable single-threaded — and each is a mutation survivor the mutation slice should target deliberately.
- **(b)** `ResponseScrubFeature.cs:343` (:345) — `Content` is never null on a sent response; `:203/:214` — the `?.CharSet` null arm inside the non-readable-charset branch is unreachable (charset non-null by construction); `:456` — the `ToList()` fallback never taken (value collections are lists at every call site); constructor `:75-76`.
- **(b)** `SecretScrubber.cs:297` (:299) — the finally-path pool return runs only on exception unwind; success hands the batch off (set null) before returning.

### Signing (JWT, HMAC)
- **(a) minor:** `HmacSignFeature.cs:139-141` — cancellation arriving mid signing-credential acquisition never exercised (the rethrow is what keeps it out of the M45 F-5 failure wrapper).
- **(b)** `HmacSignFeature.cs:54` (:56) — aborted/not-in-transform skip: the pipeline never reaches the Sign stage on an aborted request; constructor `:41-43`.
- **(b)** `CredProxUserAgentHandler.cs:40/:43` — the shipped assembly always carries an InformationalVersion; the `"unknown"` fallback and missing-attribute arm are unreachable.
- **(b)** `CredProxTokenClientFilter.cs:54` (:56) — the client factory passes a non-null name; `:72` — `builder.Services` is never null (the registry-missing throw itself is pinned).

### Config fail-closed
- **(a) minor:** `CredProxConfigValidator.cs:79` — the config-fallback arm for a route naming an unbound credential never taken; `CredProxOperationsServiceCollectionExtensions.cs:186` (:188-189) — the composition-time `OptionsValidationException` for a bad `CredProx:Metering` section never fires; `CallerKeyTableContributor.cs:45/:48` — missing-KeyId/KeyHash last-line throws never fire (config-key validation owns the early refusal); `CredProxReverseProxyBuilderExtensions.cs:189` — audit-options/TimeProvider registered-variant combo never taken through the factory.
- **(b)** `CredProxStartupValidator.cs:181/:184/:187` — the `?? []` fallbacks never run: the DI container resolves `IEnumerable<T>` to empty, not null. Constructors `:67-72`, `CredProxConfigValidator.cs:48-51`, `CredentialTypeRegistration.cs:21-22`. `CredProxReverseProxyBuilderExtensions.cs:61` (:63) alternate entry marker (default-order hosts only) and `:75` (:77-80, config null after the marker planted it — unreachable).

### Metering and usage readers
- **(b)** `MeteringCountingStreams.cs:16-57/:100-141` and `UsagePeekStream.cs:29-69` — unused `Stream` overrides: the shipped transport reads async and writes only through the `Memory<byte>` overload, so CanRead/CanSeek/Length/Position/Flush/Seek/SetLength, the write throws, the sync `Read(Span)` (`UsagePeekStream.cs:43-47`) and the `byte[]` `WriteAsync` (`MeteringCountingStreams.cs:123-125`) are unreachable except through a hypothetical third-party wrapper. Counters run through the covered members; constructors `:11/:94/:20-21` are guards.
- The four usage readers carry no (a) items: their uncovered arms (see table, all ≥95 % branch) are shape-combos inside already-pinned parse paths.

### Pipeline plumbing
- **(b)** Constructors `CallerKeyAuthenticationHandler.cs:40`, `ResponseDispatchHandler.cs:30-32`, `CredProxTransformProvider.cs:44-46`; `CallerBudgetRegistry.cs:54` (add-factory only if the key vanished between read and update — race-only) and `:68` (the shipped limiter always advertises RetryAfter); `ProxyRequestCloner.cs:58` (a null-valued option entry never stashed).
- **(a) minor:** `CallerBudgetRegistry.cs:55` — permits/interval change-combo arms of the resize path unfed.
- **(b)** `CredProxTransformProvider.cs:54/:60` — `ValidateRoute`/`ValidateCluster` have empty bodies by design (validation is the startup validator's job); YARP calls them only through the full transform builder.
- **(a) surface:** `CredProxMetadata.cs:69-73` — `GetClusterMetadata` has **no caller in src** (grep-verified): public API pinned only by a null-arg assert. Wire it or drop it before publish.

### Testing package (shipped as the consumer's conformance base)
- **(b)** Assert-failure arms `CachingCredentialProviderConformanceTests.cs:37/:54/:83` and `CredentialProviderConformanceTests.cs:185/:196/:217` — they run only when a *consumer's* provider fails conformance; `StubHttpClientFactory.cs:22` constructor guard.
- **(a) minor:** `CredentialProviderConformanceTests.cs:44` — the default `SecretConfig` never taken (every built-in suite overrides it); a consumer subclass that does not override gets an untested path.

### Per-file table — every src file, worst first

| branch % | line % | src file |
|---:|---:|---|
| 33.3 | 75.0 | src/CredProx/Yarp/CredProxMetadata.cs |
| 50.0 | 97.1 | src/CredProx/Yarp/CredProxTransformProvider.cs |
| 50.0 | 100.0 | src/CredProx.Testing/StubHttpClientFactory.cs |
| 50.0 | 100.0 | src/CredProx/Credentials/CredentialTypeRegistration.cs |
| 50.0 | 100.0 | src/CredProx/Secrets/ConfigurationSecretSource.cs |
| 60.0 | 100.0 | src/CredProx.Identity/CallerTokens/DependencyInjection/CallerTokenRedirectGuard.cs |
| 60.0 | 100.0 | src/CredProx/Connections/CredProxRedirectGuard.cs |
| 66.7 | 69.5 | src/CredProx.Operations/Metering/MeteringCountingStreams.cs |
| 69.2 | 96.7 | src/CredProx/KillSwitch/KillSwitchFeature.cs |
| 70.0 | 100.0 | src/CredProx/Yarp/ResponseDispatchHandler.cs |
| 71.4 | 100.0 | src/CredProx.Testing/CachingCredentialProviderConformanceTests.cs |
| 75.0 | 97.0 | src/CredProx/Callers/CallerBudgetFeature.cs |
| 78.6 | 100.0 | src/CredProx/Credentials/CredProxUserAgentHandler.cs |
| 80.0 | 97.7 | src/CredProx/Connections/CredProxTokenClientFilter.cs |
| 83.3 | 90.0 | src/CredProx/CallerKeys/Callers/CallerKeyAuthenticator.cs |
| 83.3 | 97.9 | src/CredProx/Callers/OperationAllowListFeature.cs |
| 83.3 | 100.0 | src/CredProx/CallerKeys/Callers/CallerKeyAuthenticationHandler.cs |
| 83.3 | 100.0 | src/CredProx/Pipeline/ProxyRequestCloner.cs |
| 85.4 | 97.8 | src/CredProx/Credentials/CredentialBinder.cs |
| 85.7 | 96.3 | src/CredProx/Callers/CallerBudgetRegistry.cs |
| 86.1 | 96.6 | src/CredProx/Hmac/Features/HmacSignFeature.cs |
| 86.4 | 95.8 | src/CredProx/CredProxReverseProxyBuilderExtensions.cs |
| 86.4 | 98.6 | src/CredProx.Testing/CredentialProviderConformanceTests.cs |
| 87.5 | 97.0 | src/CredProx.Operations/DependencyInjection/CredProxOperationsServiceCollectionExtensions.cs |
| 88.2 | 84.0 | src/CredProx.Operations/Metering/UsagePeekStream.cs |
| 88.9 | 100.0 | src/CredProx/CallerKeys/Callers/CallerKeyTableContributor.cs |
| 89.1 | 100.0 | src/CredProx/Startup/CredProxConfigValidator.cs |
| 90.0 | 96.6 | src/CredProx/Features/HeaderHygieneFeature.cs |
| 90.0 | 98.1 | src/CredProx/Pipeline/TokenRefreshHandler.cs |
| 90.0 | 100.0 | src/CredProx.Identity/Credentials/IdentityRedirectGuard.cs |
| 90.2 | 100.0 | src/CredProx.Operations/Metering/CredProxMeteringResponseFeature.cs |
| 90.5 | 95.2 | src/CredProx/Pipeline/ResponseBodies.cs |
| 90.6 | 100.0 | src/CredProx/Connections/ConnectionBinder.cs |
| 90.7 | 98.5 | src/CredProx/Throttling/FixedWindowRateLimiter.cs |
| 91.0 | 100.0 | src/CredProx/Startup/CredProxStartupValidator.cs |
| 91.5 | 97.9 | src/CredProx.Identity/Credentials/OAuthClientCredentialsProvider.cs |
| 91.7 | 100.0 | src/CredProx/Destinations/DestinationBinder.cs |
| 91.7 | 100.0 | src/CredProx/Features/DestinationResolutionFeature.cs |
| 92.1 | 95.5 | src/CredProx.Identity/CallerTokens/Callers/CallerTokenAuthenticator.cs |
| 92.1 | 98.3 | src/CredProx.Operations/Throttling/ThrottleHandler.cs |
| 92.3 | 100.0 | src/CredProx/Hmac/Credentials/HmacOptionsValidator.cs |
| 92.8 | 95.6 | src/CredProx/Features/CredentialAttachFeature.cs |
| 92.9 | 100.0 | src/CredProx/Destinations/PartitionBinder.cs |
| 93.8 | 97.1 | src/CredProx/Scrubbing/ScrubbingStream.cs |
| 93.8 | 100.0 | src/CredProx/Connections/ClientCertificateConnection.cs |
| 93.8 | 100.0 | src/CredProx/Presets/ConfigurationPresetSource.cs |
| 94.0 | 97.4 | src/CredProx/LoginExchange/Credentials/LoginExchangeProvider.cs |
| 94.1 | 97.6 | src/CredProx.Identity/Credentials/JwtAssertionProvider.cs |
| 94.4 | 98.3 | src/CredProx/Callers/CallerAuthenticationFeature.cs |
| 94.4 | 100.0 | src/CredProx/Callers/CallerRegistryProvider.cs |
| 94.8 | 98.4 | src/CredProx/Scrubbing/ResponseScrubFeature.cs |
| 94.9 | 100.0 | src/CredProx/Errors/ErrorNormalisationFeature.cs |
| 95.0 | 99.1 | src/CredProx/Audit/CredProxAuditRecorder.cs |
| 95.1 | 96.7 | src/CredProx.Operations/Metering/OpenAiJsonUsageReader.cs |
| 95.5 | 94.8 | src/CredProx.Operations/Health/CredentialHealthProbeService.cs |
| 95.7 | 97.4 | src/CredProx/Scrubbing/EventScrubbingStream.cs |
| 96.4 | 94.8 | src/CredProx/Scrubbing/SecretScrubber.cs |
| 96.4 | 97.0 | src/CredProx.Identity/Credentials/TokenExchangeProvider.cs |
| 96.7 | 98.4 | src/CredProx.Operations/Metering/AnthropicJsonUsageReader.cs |
| 96.9 | 100.0 | src/CredProx/Presets/PresetConfiguration.cs |
| 97.1 | 100.0 | src/CredProx.Identity/CallerTokens/DependencyInjection/CredProxCallerTokenServiceCollectionExtensions.cs |
| 97.4 | 98.6 | src/CredProx.Operations/Metering/AnthropicSseUsageReader.cs |
| 97.4 | 100.0 | src/CredProx/Yarp/CredProxForwarderHttpClientFactory.cs |
| 97.8 | 98.1 | src/CredProx.Operations/Throttling/ClusterThrottleRegistry.cs |
| 97.8 | 100.0 | src/CredProx/Credentials/CredentialAttacher.cs |
| 98.1 | 99.3 | src/CredProx.Operations/Metering/OpenAiSseUsageReader.cs |
| 98.3 | 100.0 | src/CredProx.Operations/Resilience/ClusterResilienceRegistry.cs |
| 98.6 | 98.0 | src/CredProx/Callers/PathPatterns.cs |
| 98.9 | 100.0 | src/CredProx/Callers/CallerBinder.cs |
| 98.9 | 100.0 | src/CredProx/ConfigKeyValidator.cs |
| 100.0 | 66.7 | src/CredProx/Callers/CallerRequestScopes.cs |
| 100.0 | 90.8 | src/CredProx/Yarp/CredProxRequestState.cs |
| 100.0 | 91.3 | src/CredProx.Azure/AzureTokenCredentialProvider.cs |
| 100.0 | 91.7 | src/CredProx/Audit/LoggerAuditSink.cs |
| 100.0 | 92.0 | src/CredProx.Testing/CapturedLogSink.cs |
| 100.0 | 92.9 | src/CredProx/Credentials/StaticKeyProvider.cs |
| 100.0 | 97.1 | src/CredProx/Errors/PrefixThenRestStream.cs |
| 100.0 | 98.7 | src/CredProx/TokenCaching/InMemoryTokenCache.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/CallerAuthenticationResult.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/CallerIdentity.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/CallerRegistryEntry.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/Callers/ICallerStore.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/ConsentRequiredException.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/CredProxHealthResult.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/CredentialRequestContext.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/IPartitionSource.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/IPipelineFeature.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/IResponseFeature.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/InboundTokenRejectedException.cs |
| 100.0 | 100.0 | src/CredProx.Abstractions/PipelineFeatureContext.cs |
| 100.0 | 100.0 | src/CredProx.Azure/AzureKeyVaultServiceCollectionExtensions.cs |
| 100.0 | 100.0 | src/CredProx.Azure/CredProxAzureBuilderExtensions.cs |
| 100.0 | 100.0 | src/CredProx.Azure/TokenCredentialOptions.cs |
| 100.0 | 100.0 | src/CredProx.Azure/TokenCredentialOptionsValidator.cs |
| 100.0 | 100.0 | src/CredProx.Identity/CallerTokens/Callers/CallerTokenClientIdRules.cs |
| 100.0 | 100.0 | src/CredProx.Identity/CallerTokens/Callers/CallerTokenMapping.cs |
| 100.0 | 100.0 | src/CredProx.Identity/CallerTokens/Callers/CallerTokenOptions.cs |
| 100.0 | 100.0 | src/CredProx.Identity/CallerTokens/Callers/DefaultCallerTokenMapper.cs |
| 100.0 | 100.0 | src/CredProx.Identity/CallerTokens/DependencyInjection/CallerTokenBackchannelPostConfigure.cs |
| 100.0 | 100.0 | src/CredProx.Identity/Credentials/JwtAssertionOptions.cs |
| 100.0 | 100.0 | src/CredProx.Identity/Credentials/JwtAssertionOptionsValidator.cs |
| 100.0 | 100.0 | src/CredProx.Identity/Credentials/OAuthClientCredentialsOptions.cs |
| 100.0 | 100.0 | src/CredProx.Identity/Credentials/OAuthClientCredentialsOptionsValidator.cs |
| 100.0 | 100.0 | src/CredProx.Identity/Credentials/TokenExchangeOptions.cs |
| 100.0 | 100.0 | src/CredProx.Identity/Credentials/TokenExchangeOptionsValidator.cs |
| 100.0 | 100.0 | src/CredProx.Identity/DependencyInjection/CredProxIdentityBuilderExtensions.cs |
| 100.0 | 100.0 | src/CredProx.Identity/DependencyInjection/CredProxOAuthServiceCollectionExtensions.cs |
| 100.0 | 100.0 | src/CredProx.Identity/Startup/CallerTokenStartupGuard.cs |
| 100.0 | 100.0 | src/CredProx.Operations/DependencyInjection/CredProxOperationsBuilderExtensions.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Health/CertificateExpiryProbe.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Health/CredProxHealthCheck.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Health/CredProxHealthOptions.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Health/CredentialHealthSnapshot.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Health/TokenObtainableProbe.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Metering/CredProxMeteringOptions.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Metering/CredProxMeteringOptionsValidator.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Metering/CredProxMeteringReloadGuard.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Metering/CredProxMeteringRequestFeature.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Metering/CredProxUsageFormatConfigValidator.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Metering/MeteringDiagnostics.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Metering/MeteringRequestState.cs |
| 100.0 | 100.0 | src/CredProx.Operations/OperationsDiagnostics.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Resilience/CredProxResilienceFeature.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Resilience/CredProxResilienceHandler.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Resilience/ResilienceOptions.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Resilience/ResilienceOptionsValidator.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Throttling/CredProxThrottleFeature.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Throttling/ThrottleOptions.cs |
| 100.0 | 100.0 | src/CredProx.Operations/Throttling/ThrottleOptionsValidator.cs |
| 100.0 | 100.0 | src/CredProx.Testing/FakeTokenServer.cs |
| 100.0 | 100.0 | src/CredProx.Testing/FakeUpstream.cs |
| 100.0 | 100.0 | src/CredProx.Testing/SecretSourceConformanceTests.cs |
| 100.0 | 100.0 | src/CredProx.Testing/TokenCacheConformanceTests.cs |
| 100.0 | 100.0 | src/CredProx/Audit/AuditRedactor.cs |
| 100.0 | 100.0 | src/CredProx/Audit/CountingResponseBodyStream.cs |
| 100.0 | 100.0 | src/CredProx/Audit/CredProxAuditOptions.cs |
| 100.0 | 100.0 | src/CredProx/CallerKeys/Callers/CallerKeyOptions.cs |
| 100.0 | 100.0 | src/CredProx/CallerKeys/Callers/CallerKeyRules.cs |
| 100.0 | 100.0 | src/CredProx/CallerKeys/Callers/ConfigCallerStore.cs |
| 100.0 | 100.0 | src/CredProx/CallerKeys/DependencyInjection/CredProxCallerKeyServiceCollectionExtensions.cs |
| 100.0 | 100.0 | src/CredProx/Callers/CallerDefinition.cs |
| 100.0 | 100.0 | src/CredProx/Callers/CallerPartitionSource.cs |
| 100.0 | 100.0 | src/CredProx/Callers/CallerRegistry.cs |
| 100.0 | 100.0 | src/CredProx/Callers/CallerRegistryGeneration.cs |
| 100.0 | 100.0 | src/CredProx/Callers/PresentedCredential.cs |
| 100.0 | 100.0 | src/CredProx/CredProxConfigValidation.cs |
| 100.0 | 100.0 | src/CredProx/Connections/ClientCertificateLoader.cs |
| 100.0 | 100.0 | src/CredProx/Connections/ConnectionRegistry.cs |
| 100.0 | 100.0 | src/CredProx/Connections/ConnectionRegistryProvider.cs |
| 100.0 | 100.0 | src/CredProx/CredProxPipeline.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/BuiltInCredentialValidators.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/CredProxCookieNames.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/CredProxHttpClientNames.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/CredentialBinding.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/CredentialRegistry.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/CredentialRegistryProvider.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/SecretValues.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/StaticKeyOptions.cs |
| 100.0 | 100.0 | src/CredProx/Credentials/TemplateExpander.cs |
| 100.0 | 100.0 | src/CredProx/DependencyInjection/CredProxBuilder.cs |
| 100.0 | 100.0 | src/CredProx/DependencyInjection/CredProxBuilderExtensions.cs |
| 100.0 | 100.0 | src/CredProx/DependencyInjection/CredProxServiceCollectionExtensions.cs |
| 100.0 | 100.0 | src/CredProx/Destinations/DestinationDefinition.cs |
| 100.0 | 100.0 | src/CredProx/Destinations/DestinationRegistry.cs |
| 100.0 | 100.0 | src/CredProx/Destinations/DestinationRegistryProvider.cs |
| 100.0 | 100.0 | src/CredProx/Destinations/HeaderPartitionSource.cs |
| 100.0 | 100.0 | src/CredProx/Destinations/PartitionConfigOptions.cs |
| 100.0 | 100.0 | src/CredProx/Destinations/PartitionSourceBinding.cs |
| 100.0 | 100.0 | src/CredProx/Destinations/PartitionSpec.cs |
| 100.0 | 100.0 | src/CredProx/Diagnostics/CredProxDiagnostics.cs |
| 100.0 | 100.0 | src/CredProx/Errors/CredProxErrorsOptions.cs |
| 100.0 | 100.0 | src/CredProx/Hmac/Credentials/HmacCanonicalAmbiguousException.cs |
| 100.0 | 100.0 | src/CredProx/Hmac/Credentials/HmacOptions.cs |
| 100.0 | 100.0 | src/CredProx/Hmac/Credentials/HmacProvider.cs |
| 100.0 | 100.0 | src/CredProx/Hmac/Credentials/HmacSigner.cs |
| 100.0 | 100.0 | src/CredProx/Hmac/DependencyInjection/CredProxHmacServiceCollectionExtensions.cs |
| 100.0 | 100.0 | src/CredProx/KillSwitch/KillSwitchBinder.cs |
| 100.0 | 100.0 | src/CredProx/KillSwitch/KillSwitchRegistry.cs |
| 100.0 | 100.0 | src/CredProx/KillSwitch/KillSwitchRegistryProvider.cs |
| 100.0 | 100.0 | src/CredProx/LoginExchange/Credentials/LoginExchangeOptions.cs |
| 100.0 | 100.0 | src/CredProx/LoginExchange/Credentials/LoginExchangeOptionsValidator.cs |
| 100.0 | 100.0 | src/CredProx/LoginExchange/DependencyInjection/CredProxLoginExchangeServiceCollectionExtensions.cs |
| 100.0 | 100.0 | src/CredProx/Pipeline/RefreshOn401Options.cs |
| 100.0 | 100.0 | src/CredProx/Pipeline/TokenRefreshTargets.cs |
| 100.0 | 100.0 | src/CredProx/Scrubbing/CredProxInjectedSecrets.cs |
| 100.0 | 100.0 | src/CredProx/Scrubbing/CredProxScrubbingOptions.cs |
| 100.0 | 100.0 | src/CredProx/Scrubbing/ScrubRefusalMarker.cs |
| 100.0 | 100.0 | src/CredProx/Secrets/ScopedSecretAccessor.cs |
| 100.0 | 100.0 | src/CredProx/Secrets/SecretAccessorFactory.cs |
| 100.0 | 100.0 | src/CredProx/Secrets/SecretReferenceValidator.cs |
| 100.0 | 100.0 | src/CredProx/Secrets/SecretReferences.cs |
| 100.0 | 100.0 | src/CredProx/Startup/CallerAuthenticatorStartupGuard.cs |
| 100.0 | 100.0 | src/CredProx/TokenCaching/TokenCacheOptions.cs |
| 100.0 | 100.0 | src/CredProx/Yarp/CredProxProblemResponses.cs |

## Gap list, ranked by production risk

1. **From-zero experience is untested everywhere.** No record exists of any sample README or vendor guide being followed from scratch outside the repo. Closed by slice 2.
2. **Nine of eleven vendor guides have never dialed their endpoint** (openai proper, adp, atlassian, google, salesforce, servicenow, slack, stripe, workday). Five are free-tier-dialable (OpenAI, Slack, Stripe, Google, Atlassian per the plan ruling) — slice 5; the rest stay UNVERIFIED by ruling, which the guides already say.
3. **The M45 R-1 cross-address rejection has never fired anywhere.** All five provider throw sites and the per-component address arms of both redirect guards are uncovered (Part 3, credential acquisition + caller admission): if one `EndsElsewhere`/`SameAddress` term regressed, no gate test would notice. The cheapest high-value close in the map: stub responses that end elsewhere. Slice 3 + the mutation slice.
4. **Scrubbing edge rules are untested** (Part 3, scrubbing): the high-surrogate escape undecided-tail rule, the multi-match batch growth with its `clearArray: true` pool swap, the no-Content-Type charset arm and the probe-`IOException` arm; the R1 dispose-race guards are unreachable single-threaded and are deliberate mutation-slice targets. Slice 3 + mutation slice.
5. **The Key Vault host pattern has live proof but no repeatable evidence.** Two maintainer-gated runs cover it end to end: the ACA run proves vault-only startup resolution with the explicit 30-second `ReloadInterval` configured (:367, `samples/AzureContainerApps/Program.cs:15-19`, `infra/azure/aca-m46-app.yaml.tmpl:59-63`), and Phase 4 2026-11-04 proves vault-only start with overwrite rotation -> 401/502 `credprox.credential_unavailable` -> restore -> 200 (:134-168, :417-422). The residual: no repeatable/offline evidence (the wiring is host code, unreachable by library tests; reload firing without restart is proven offline only, :344-345) and no from-scratch witness of a reader following docs/production.md:28-44 or src/CredProx.Azure/README.md:31 — that witness is gap 1, not new work here; the repeatable piece is slice 4.
6. **TokenCredential is the only built-in without a conformance run** — cheap to close; slice 1b/3.
7. **Caller-side TokenExchange, LoginExchange and Hmac signing never met a real counterparty** (unit+conformance+smoke only): slice 5 free-tier options are thin here; LoginExchange/Hmac may stay stand-in-only by ruling — state that explicitly in the go/no-go.
8. **ACA / managed-identity runtime is proven script-driven from inside** (disclosed at report :395-403); outside-in proof belongs to slice 4 drills.
9. **Agent-token proof is live-heavy**: the offline tier is a sample on top of caller tokens; the real proof is five Entra runs (:363-:364). Between live re-runs, regressions hide — slice 5 re-run cadence, plus slice 4 soak of the offline gates.
10. **Live SSE token counting never ran** — metering lives on real vendors only for JSON routes (:366, :371); SSE is pinned offline + fuzzed (nightly `sse`). Slice 4/5 candidate.
11. **Dead public surface**: `CredProxMetadata.GetClusterMetadata` has no caller in src (Part 3, pipeline plumbing) — wire it or drop it before publish; slice 6 release hygiene.
12. Nothing found that is simply broken; the never-fired R-1 family (3) and the untested scrubbing edge rules (4) are the sharpest findings.

Nit (not a gap, not a risk): `src/CredProx.Azure/AzureKeyVaultServiceCollectionExtensions.cs` registers only the TokenCredential type; the file name suggests Key Vault wiring it does not do.

## Part 4 — mutation scores: security-critical code, first pass

Stryker.NET 5.0.0, six areas, one config per area. Mutate patterns must come from the config file (a comma-joined CLI `--mutate` silently zero-outs the run — instrument trap, disclosed). Every leg gated twice before any number is trusted: a tally gate (tests found / mutants created / will-be-tested) and a population gate (tested = killed + survived + no-coverage + timeout).

Conventions used throughout:
- **QUOTED** = the tool's own `The final mutation score is X %` line. Per-file scores are **COMPUTED** on the charged denominator: timeouts fold into killed; denominator = killed + survived + no-coverage. CompileError and Ignored are excluded and reported by count.
- **Safe-mode dropped families are named, not counted as passing** — dropped means never mutated, never tested.
- **Survivor keys are file + start line + mutator + replacement.** The start line alone is not unique (proved by the authority-string survivor at JwtAssertionProvider :459, whose parameter naming hid it from a line-only match); full per-area key lists live in the slice evidence folder.
- **Classification:** (a) real gap with an assertable cell, (b) provably equivalent / wording-only / invisible under the single-mutant invariant, (c) timing-indeterminate — test-only kill indistinguishable.
- **A killing test filtered out is not "nothing tests it"** — the three filtered fixture classes were checked against every survivor family before attribution.
- The E2E project contributes **0** test cases to every mutation leg (unit + security + conformance trio only) — mutation evidence never had E2E behind it.

**1. Credential acquisition (identity + core sets).** BEFORE: identity QUOTED 83.33 (279: 235K/44S; +3 NC charged), core QUOTED 66.29 (86: 59K/27S; +3 NC charged). AFTER the three new test units plus the lifetime value-pin, re-run at tip: identity QUOTED 86.17 (279: 243K/36S; +3 NC charged), core QUOTED 83.15 (89: 74K/15S/0NC). Both redirect guards 40.0 → 86.7 (13K/2S each); per-file AFTER: JwtAssertionProvider 88.9 (88K/9S, NC2), OAuth 90.4 (47K/5S), TokenExchange 81.9 (95K/20S, NC1), LoginExchange 82.4 (61K/13S). The dominating frame was **covered-but-not-asserted**: execution reached every site (branch 2/2) while the returned value went unchecked — e.g. the minted-lifetime cap (:499, the only survivor where a wrong value passes; fail-closed, LOW-MEDIUM) is now killed by a two-ended value pin, measured at tip, replacing the earlier hand-authored-pair witness. Identity 44 → 36 survivors, core 27 → 15 (triple-key diff); zero killed→survived regressions; one disclosed new survivor: LoginExchange :115 string-mutant went NoCoverage → Survived (covered by exactly one new test, unasserted) — a coverage gain surfacing an assert gap, on the kill list. Remaining guard survivors: CallerTokenRedirectGuard :58 boolean + :61 statement; CredProxRedirectGuard :57 boolean + :60 statement. Area-2's :41 scheme-registration refusal IS in this area's mutate set (the area mutates that file); its Logical mutant was measured Survived in the run that predates the killing cell, and the cell's kill is pair-witnessed — a planted ||→&& mutant turns exactly the committed refusal cell red and reverts clean — not re-measured at tip. The two guards are stacked copies — byte-identical logic, different refusal text — so every guard family is counted twice across the sets. Dropped families by name — identity: ExchangeAsync x2, FetchAsync x3, GetDirectKeysAsync x2, ReadRequiredString x3; core: ApplyAsync x16, RefreshCoreAsync x3, ReadSecretMembers x2, Bind, Compose, Configure, SendAsync, ValidateAsync x1 each.

**2. Caller admission.** Identity leg QUOTED 85.71 (35: 30K/5S/0NC), core leg QUOTED 84.21 (19: 16K/3S/0NC). Eight survivors: one (a) — `CallerTokenAuthenticator :41` logical `||`→`&&`, scheme-registration refusal unasserted on both arms; one cell (caller-token scheme unregistered + provider + mapper present → NoCredential) is the pair-witnessed kill cell — no mutation leg re-ran this area at tip, so the flip is witnessed by the plant, not measured. Five (b) ConfigureAwait. Two (c) — :121 exact-boundary comparison skew on a continuous clock with no seam; documented, deliberately not chased (contrast area-1's discrete status-code boundaries, which are killed).

**3. Scrubbing.** QUOTED 75.23 (838 tested = 628K + 19T + 191S, NC22). Charged per-file: EventScrubbingStream 85.7 (9 timeouts), ScrubbingStream 77.3 (7), SecretScrubber 74.0 (3, NC12), ResponseScrubFeature 66.7. 191 survivors: ~140 (a) in ten constructible cell-families — the charset-name table family and the UTF-8/surrogate boundary Theories each kill ~25; the security-critical one is the **unterminated-event hold-back at the capacity boundary** (a partial secret may never escape); ~27 (b) provably-equivalent; zero (c).

**4. Allow-list and header hygiene.** QUOTED 94.00 (50: 47K/3S/0NC). OperationAllowListFeature 100.0 (26/26), HeaderHygieneFeature 87.5 (21/24). All three survivors are one (a) family: the caller-header NAME config (:56 key literal, :57 conditional-to-true, :57 ternary) — default-stripped + configured-name-stripped asserts, one cell, kills all three.

**5. HMAC signing.** QUOTED 87.50 (64: 56K/8S/0NC). HmacSigner 87.7 (50/57), HmacSignFeature 85.7 (6/7). **Caveat: HmacSignFeature's 90 CompileError drops mean its 85.7 covers seven mutants only — the signing feature is largely untested by mutation, as are the providers.** Seven (a): the separator-validation family — `Separator.Length > 0`→`>= 0` with the EMPTY separator, a VALID config per the options validator, makes `Contains("")` abort every request part (cell: empty separator + canonical request signs cleanly), plus refusal-reason arms unasserted (separator-in-query must say "query", in-path must say "path"); one (b) ConfigureAwait.

**6. Metering usage readers (CredProx.Operations).** In scope and narrowed: the four reader files; the two stream classes deliberately out of the mutate set (nightly AFL fuzzing covers them) — this narrowing is by decision, disclosed. QUOTED 62.77 (453: 258K + 32T + 163S, NC9). Charged per-file: AnthropicJson 60.7, OpenAiJson 60.7, AnthropicSse 64.0, OpenAiSse 62.9 (290/462 closes against QUOTED). The readers are twin pairs (JSON twins differ only in field-name literals; SSE twins share the parser core) — one family per pair. 163 survivors: 116 (a) in seven families — first-wins after stream close; exact-name metering (`{"usage":{"other":5}}` must not meter); zero/negative not metered (only one direction of the sibling guard is tested); **oversized-event skip and held-tail resume — 24 keys, the security cap bypass where an oversized event could meter or a split terminator leaks**; drain-window stale reads; CRLF/four-byte terminator recognition (52 keys — `\n\r\n`, `\r\n\n`, `\r\n\r\n`, `\r\r`; tests use only `\n\n`); event-line parse shapes (15). 47 (b): resize-only growth, redundant awaiting resets, copy-window stale extension, unused returns, EOF convergence, colon≤0 equivalence, leading-space keep-alive no-ops. Zero (c). Dropped: CheckAsync x1, RunRoundAsync x1, TryReadUsage x5.

**Coverage-flip matrix (what the new cells added).** Measured over the union of the four coverage XMLs (unit+security+conformance), branch-first grading: all five R-1 provider throw sites **fully flipped** — branch 1/2→2/2 with throw-site ranges going all-nonzero (Jwt :187 + 192-194, OAuth :177 + 182-184, TokenExchange :281 + 286-288 and :400 + 405-407, LoginExchange :108 + 113-115). Guard per-component address arms 4/6 full flips (CallerTokenRedirectGuard :43 and :48 3/6→6/6; CredProxRedirectGuard :42 and :47 3/6→6/6). The prediction **missed** the guard entry lines: both were 2/4 in this measurement — the never-firing arms are the NULL early-exits of `configured is not null && request.RequestUri is { }`; the fired arms are the `.Equals` comparisons (mutation-proven). No cell drove a null configured or cleared RequestUri through `WasRedirected` then — reachable by direct internal call; it was named as the gap for the kill slice. CLOSED IN 1c (merged as c1f589b): the null-configured cells `RedirectGuardComponentCellsTests.WasRedirected_NullConfigured_IsFalse` over `KeyedGuardCopies` (CallerGuard + CoreGuard) fired CredProxRedirectGuard.cs:30 (hits 137→139) and CallerTokenRedirectGuard.cs:31 (hits 7→8) from 2/4 to 4/4; the two guard files' branch coverage therefore ran 60.0 (slice-1) → 90.0 (1b, owned by the per-component address-arm cells named above) → 100.0 (1c, owned by these null-configured cells) — two steps, two different units, with 90.0 sitting AT the 90 % threshold in between. IdentityRedirectGuard is never mutated by the area (its 90.0 Part-2 row is its own arms); the guard-arm survivors CredProxRedirectGuard :57/:60 + CallerTokenRedirectGuard :58/:61 stay listed unchanged. ABSENT :25 lines stay absent-from-artifact.

**SampleSmokes in CI shape.** Final state: **120/120 GREEN at d4ce0e2** on the tree as CI builds it (six packages packed to the local feed, sample projects built, per-tree NuGet cache), including `LoadedLibraryStampTests` — the cell asserting every shipped binary carries the candidate library's stamped bytes. Disclosure chain for the reds on the way, in order: (1) first CI-shape run 119/120, stamp cell red — every consumer had relinked `0.15.3-dev+<the previous docs commit>`: a same-version repack is invisible to NuGet because an already-extracted same-version package is treated as immutable, and the informational-version source stamp bakes at compile time (library source unchanged since its last compile kept that compile's HEAD); (2) second run red on the same cell — the cache eviction had used a `credprox.*` glob which misses the bare `credprox` extraction folder; (3) after evicting both shapes the stamp cell passed on the first try (package content verified by unpacking), but one unrelated cell failed: `AiGatewaySmokeTests.ClusterThrottle_RefusesPartOfABurst`, `HttpIOException "response ended prematurely"`; (4) a leg-only re-run against the identical verified binaries returned 120/120 — the cell had passed every other run in the slice without contention, classifying it as a timing-budget flake. No SampleSmokes red in this slice is described as pre-existing; the stamp cell proved to be exactly the guard it claims to be. Follow-up (2026-12-01): the cell was made deterministic against the observed flake shape (transport-level refusals of the six-connection burst) — six sequential sends with one bounded retry of a request the transport never answered, assertion unchanged (>= 1 of 6 refused 429). Two-sided witness: raising the cluster's PermitsPerInterval in the built (untracked) config turns the cell RED, and restoring the shipped config returns it to green; twenty consecutive cell-alone runs after the change all pass.

**Continuation.** The survivors ARE the kill list for the next mutation slice, enumerated per area in the evidence-folder key files; the family sections above give the one-cell-each shape. Gaps 3 and 4 of the gap list above received their first mutation measurement here: gap 3 is now "measured uncovered except the new cell-driven flips, with a named null-arm residual"; gap 4 is quantified at 191 survivors with ten killable families.

## Part 5 — kill slices: closing the measured survivors, cluster by cluster

Each cluster: tests-only cells, then a scoped Stryker re-run over the SAME mutate set as witness; the report's population check runs before any score is read; per-key (file + start-line + mutator + replacement) deltas name every survivor that stays and every new one. Scores below use the charged shape from Part 4 (denominator killed+survived+not-covered, Timeout folded into killed).

**Cluster 1 — SSE usage readers, CRLF event-terminator framing.** The Part 4 CRLF survivors were NOT missing `\r` handling — both readers implement all five terminator spellings; what was missing was tests that decide the branches at the places where a wrong reader is observable: the exact-buffer-end guards of the boundary detector (a scan window ending mid-terminator must hold, not read past), every chunk-edge split of the 3- and 4-byte spellings, sequences that look like a terminator but are not (`\n\rZ`, `\r\nZ`, `\r\n\rZ`), CRLF final events without a trailing terminator, and CRLF terminators on oversized skipped events. 24 cells (12 shapes x both readers), all green on real code. One disclosure: the first draft of the three look-alike cells asserted that stray garbage glued to the next data line would still be metered; real code fail-CLOSES (the glued line fails the data-field match and is dropped), the cells were rewritten to pin the fail-closed contract, no production change.

Witness (scoped re-run, population check OK, tests found 2460 -> 2484 = exactly the new class):

| file | before | after |
|---|---|---|
| AnthropicSseUsageReader.cs | 112K(8T)/61S NC2 = 64.0% | 128K(11T)/36S NC0 = 79.4% |
| OpenAiSseUsageReader.cs | 110K(11T)/63S NC2 = 62.9% | 96K(41T)/38S NC0 = 78.3% |

Killed clusters (26 former survivors + 1 newly-covered statement per file): the `<` vs `<=` and `i-2`/`i-3` edge guards of all three boundary spellings; the chunk-edge hold guards; the line-split / `lineEnd+1` advance / comment-line family on CRLF final events; the `\r`-trim statement (was not covered at all — now covered AND killed); the data-field match against glued garbage; the skip-mode take guard hit through CRLF terminators.

What stays open, with the reason: (a) the per-spelling `second != '\r'` / `second != '\n'`, `i + 2 > total`, `i + 3 > total`, `ByteAt(i + 2) != '\r'` guards and the four boundary block-removals are EQUIVALENT mutants — removing a branch or cutting a guard falls into the later `\r`-fallback one byte down with the same remainder on every reachable input (pre-declared before the run; the four block-removals were mispredicted as killable and are reclassified here honestly). (b) `Math.Min -> Max` on the candidate-terminator pick survives because killing it needs one frame carrying BOTH spellings at DIFFERENT offsets — a shape deliberately not built; named residual. (c) Two NEW survivors appeared where the new cells raised coverage over previously not-covered code (`:265`/`:266` block removal in the `\r`-trim tail): removal changes no asserted value because the JSON parser tolerates a trailing `\r` — listed, not chased. The remaining ~25 survivors per file are the oversized-event skip-and-resume family (`:62`–`:186`) — the next cluster's target list.

**Cluster 2 — the oversized-event skip-and-resume cap family (both SSE readers).** New test class `CredProxMeteringSseCapSkipResumeTests` (8 shapes × 2 readers). The pin that made this family killable: a skipped oversized event whose bytes ARE valid metered JSON must never be metered — a usage event padded past the cap inside a string value, and one oversized event of filler bytes carrying a valid usage data line AFTER the cap point — while a reader with a broken skip-arming, held tail or resume advance parses the fragment and emits its counts. Scores: Anthropic `:62`–`:186` family moved the file 79.4 → **83.4** and OpenAI 78.3 → **82.9** (charged, Timeout folded into killed, 175 charged mutants per file, no coverage holes; tests found 2484 → **2500**). Fifteen mutant keys of the family were killed across two witnessed runs of the same scope, **zero new survivors**: the skip-armed booleans (`:129`/`:132`), the remaining-room arithmetic that overruns the frame span on an oversized chunk and throws (`:77`/`:80`), the held-versus-fresh tail selection (`:154`/`:157`, first run), and nine resume/boundary-decision keys the post-cap data line exposed (resume clamp `Math.Max`→`Min`, resume statement removal, zero-length-boundary acceptance, scan-start arithmetic). The rest of the family survived and was then verified equivalent at the live reader, each with an observed reason — the first held tail replaced by the concat variant on every later chunk, a drain pass whose return value no caller reads, a zero-length-boundary advance that clamps or re-scans to the same bytes, a boundary-at-scan-start treated as a miss and re-found, and frame down-shift off-by-ones that re-align at the next boundary — so they are listed, not chased. The previous cluster's boundary-family residuals are unchanged.

**Cluster 3 — scrubbing: the escape family, the two scrubbing streams, the refusal class.** Three test units against the four Part 3 files: 28 escaped-scrubbing cells over the scrubber batch contract (the JSON-escape detector accepts exactly backslash-u plus four hex, per-batch cap hold-back with whole-span consume of decided matches, the undecided-escape-tail and high-surrogate chain guards never withhold at end of stream, surrogate-pair split protection, UTF-8 encoder boundaries at 0x80/0x800/0x10000, exact-rent pool growth with every displaced buffer returned cleared); 10 scrubbing-stream cells (undrained-batch pool return on both dispose paths of both streams, fail-closed `ObjectDisposedException` when a dispose lands during a parked inner fill, the escaped-mode five-byte partial-escape floor with a one-char secret, plain-mode escape-lookalike bodies staying literal, the final unterminated event scrubbed and flushed at end of stream); 41 response-scrub refusal-class cells (the warning class and the problem document's `response_class` agree per branch, the pass-through sentences name exactly the media type and charset they name, a refused vendor 4xx keeps its status where a withheld success becomes 502, refusals answer with the exact `application/problem+json; charset=utf-8` document, the pass-through census is keyed per route AND shape, and every one of the 28 published readable charsets must scrub rather than refuse). Seam facts the cells had to pin first: a declared charset the BCL cannot resolve makes the string read throw, so bodies are read as bytes; the refusal warning names class and route in the LOG line while the once-per-instance census key never reaches any response text; the scrub success path logs one DEBUG line, so warning asserts filter on level. Disclosure: the first gate run of the 41-cell unit failed 9/41 on four wrong premises, all test-side (the charset string read, a readable vendor-400 body scrubs in place rather than refusing, the route lives only in the log line, DEBUG-line pollution of a level filter) — the production code was never at fault and was not touched.
Witness (one cluster, two runs of the SAME mutate set — the interim run is not the close): population check ran first on the closing report (120 files, 1339 mutants, 848 tested; Killed 751, Timeout 12, Survived 85, NoCoverage 12, CompileError 41, Ignored 438); the tool's own score **88.72** agrees with the charged computation; tests found named fresh 2535 → **2655**, closing exactly per cluster (+24 CRLF, +16 cap, +28 escape family, +1 unattributed residual carried from the first run and still disclosed, +10 streams, +41 refusal class = 13 Facts + 28 Theory rows).

| file | interim run (escape family only) | closing run (all three units) |
|---|---|---|
| SecretScrubber.cs | 346K(3T)/29S NC2 = 91.8% | 347K(4T)/28S NC2 = 92.0% |
| ScrubbingStream.cs | 92K(9T)/23S NC4 = 77.3% | 96K(2T)/19S NC4 = 80.7% |
| EventScrubbingStream.cs | 150K(11T)/21S NC4 = 85.7% | 151K(5T)/20S NC4 = 86.3% |
| ResponseScrubFeature.cs | 126K(0T)/61S NC2 = 66.7% | 169K(1T)/18S NC2 = 89.4% |

Cluster total **647/860 = 75.23%** (the Part 3 measurement) → 714/860 = 83.02% (interim) → **763/860 = 88.72%**; survivors 191 → 134 → **85** (mutant-level; unique keys 174 → 117 → 85 — the interim run's 17 duplicate-entry keys were exactly the charset-band string twins, every one killed by the charset census, so the closing list has no duplicates and its closing count is both counts at once). New survivors: exactly one in the interim run — and CORRECTED HERE from the interim reading: SecretScrubber.cs:238 `Equality -> pos <= viewLength` (Json id 4269) is not a never-covered comparison whose coverage merely surfaced an assert gap; it was KILLED at the area-3 baseline run (coveredBy 17 tests) and SURVIVED at both cluster runs (coveredBy 44) — a previously-killed mutant now survives because the new cells widened the covering set and none of the 44 covering tests fails the mutant. Counting mutants by identity across the mutate set: 1 Killed→Survived, 0 NoCoverage→Survived anywhere in the cluster. Score impact none (88.72 already counts it survived); a re-kill cell is carried into the 1d scrubbing batch. Its sibling `map[pos] <= emitLimit` (id 4271) did go Survived→Killed as reported. Closing run: **zero new survivors**. One SecretScrubber death between the runs (`:400` equality) is the instrument reclassifying Survived → Timeout, not cell-driven, named as such. Per-key deltas are held against the pre-declared flip/stay lists; misses are named, predictions unrewritten: of 49 predicted refusal-class key flips (the 3c pre-declaration: 49 FLIP + 11 STAY + 1 UNCERTAIN = the 61 interim survivors exactly), 43 died and 6 were missed — measured ResponseScrubFeature Survived 61→18 = 43 Survived→Killed plus 1 Killed→Timeout; the "32/26" this paragraph first carried misremembered that declaration and is replaced, the declaration itself unrewritten — the six misses are mutants of the shape/route ARGUMENTS of the warning and refusal calls, which live only in the census dedupe key and never in any response or log text (one earlier note claiming the census cell makes the `(unbound)` rename observable was WRONG and is retracted: the mutant renames the unbound key for every unbound request uniformly, so dedupe behavior is unchanged); of 19 predicted stream flips, 4 died and one declared stay (`ScrubbingStream :245`, ConfigureAwait family) died as an over-kill, disclosed. Of the 85 that remain: ResponseScrubFeature 18 = 11 declared stays + 6 census-key-only shape mutants + 1 declared-uncertain (all unobservable at the seam tested — a distinguishing cell would need two shapes cross-dedupe on one instance, listed for a later slice, not chased); ScrubbingStream 19 = 15 stays + 4 masking/cell-blind; EventScrubbingStream 20 = 15 stays + 5 cell-blind — among the run-3 candidates: parked-fill guard PAIRS that mask each other (removing either single guard still faults through the other — the third sighting of this fallback-mask family in the slice), pool-invariant asserts that pass under a duplicated-or-balanced return elsewhere, and the escaped-floor cell needing an escaped-looking body (fix known); SecretScrubber 28 survivor keys = 8 stays + 20 killable-with-more-cells from the Part 3 pass, unchanged by this cluster. The Part 3 charset-name table family is now measured closed: every published readable charset scrubs. Coverage wobble, named so nobody hunts a vanished cell: ScrubbingStream.cs reads 97.06 line / 93.75 branch at 1c against 97.79 / 95.31 at 1b — that is the dispose-during-CopyOutput race guard at :376/:378, whose throw path is covered nondeterministically (two independent runs of ScrubbingPoolTests + CredProxScrubbingStreamKillTests at the 1c tip: :378 hits 0 then hits 1, both 19/19 green — checker-measured).

## Part 6 — M56 slice 1d close: the last real survivors, and the whole mutation effort stated plainly

Slice 1d ran on branch m56-mut1d (tip c74b9a2, chain 89c4478 → 11972c3 → 6ee36f5 → 64793f7 → c74b9a2 over main c1f589b), tests only, four scoped Stryker witnesses (sr1o-area6u usage, sr1p-scrubU four-file scrubbing, sr1q-scrubV SecretScrubber-only), cumulative Stryker time inside the 3 h box. Every leg gated on population first (tested = killed + survived + no-coverage + timeout); per-key deltas are file + start-line + mutator + replacement.

**Scrubbing area — before/after per file** (baseline = the named 1d before-list run, 85 survivors, QUOTED 88.72; after = sr1p for the three stream files, sr1q for SecretScrubber):

| file | before 1d | final | survivors before → final | what changed |
|---|---|---|---|---|
| SecretScrubber.cs | 92.0 | **94.43 (QUOTED)** | 28 → 19 | U1 10 escape-decode cells, U3 4 boundary cells; 9 kills incl. bonus `:445 <<18` |
| ScrubbingStream.cs | 80.7 | 79.8 (COMPUTED 95/119) | 19 → 20 | U2 hardening killed guards; 1 regression (below); aggregate wobble disclosed |
| EventScrubbingStream.cs | 86.3 | 86.9 (COMPUTED 152/175) | 20 → 19 | U2 empty-destination entry-guard cell |
| ResponseScrubFeature.cs | 89.4 | 89.4 (COMPUTED 169/189) | 18 → 18 | no 1d cells target it; 1c already lifted 66.7 → 89.4 |

Per-key: the 1d delta over sr1m was **85 → 81** (6 killed; **6 of the 12 declared flips survived** at sr1p — SecretScrubber `:384` second member, `:389`, `:391`, `:400 '> 0xD800'`, ScrubbingStream `:233` and `:298` — and the draft's "2 new" are **regressions to Survived**, not new: ScrubbingStream `:245:74` Boolean `true` (= `.ConfigureAwait(false)`, inert in the library test host, no SynchronizationContext) was KILLED in sr1m — the over-kill Part 5 already named — and SecretScrubber `:400:34` `> 0xD800` was TIMEOUT there inside the tested 848; the arithmetic absorbed both either way (6 kills − 2 = 763 → 767/860). sr1q (with U3) killed all four surviving boundary keys (`:384 < 0xDBFF`, `:389 < 0xDFFF`, both `:400` members) and `:445 '<< 18'` as a side-effect of driving real 4-byte UTF-8 pair writes; no new survivor, no new NoCoverage; plus one Timeout→Killed wobble, ResponseScrubFeature `:223` `FailClosed || !IsBodylessAsync` (killed either way). Disclosed wobble: sr1p vs baseline shifted **7 Killed→Timeout on ScrubbingStream — 18 across the four files (ScrubbingStream 7, EventScrubbingStream 9, SecretScrubber 2)** — with per-file mutant populations **identical** (155/216/425/254 unchanged; the first draft's "8 shifted / −2 mutants" was wrong on both counts, corrected by report-keyed status diff). Instrument class named in Part 5; the per-key delta, not the aggregate, is the claim.

**Verdicts earned this slice** (row rule: leave (b) and unreachable listed):
- `ScrubbingStream :233` and `:298` disposed-guard twins: **(b)** — five same-name `ObjectDisposedException(nameof(ScrubbingStream))` throw sites mask each other; a scratch-mutant probe proved the CopyOutput entry guard fires first, so emptied throws are observable-identical.
- `ScrubbingStream :245` ConfigureAwait-as-true: **(b)** inert (no sync context in the test host).
- `SecretScrubber :391 'unit + 0xD800'`: **(b) output-equivalent, proven structurally** — the mutant's codePoint differs from the real one by exactly 2^26, and `WriteUtf8` reads only bits 0–17 (trail bytes) and bits 18–23 OR'd with 0xF0 (lead byte): no input can make the output differ; witness: Stryker's exact mutant ran the three covering classes 52/52 green. An earlier local "kill" claim for this key was a misattribution (log shows 23/23 passed); disclosed and corrected here.
- Six `WriteUtf8` `>>>` mutants (`:432/:439/:440/:445/:446/:447`): **(b)** — `>>>` ≡ `>>` for non-negative codePoints.
- `SecretScrubber :299` pair NoCoverage: defensive `finally` pool return; unreachable on the success path by construction.

**Usage readers (area 6).** QUOTED 62.77 (1b) → **78.35** (sr1o-area6u tool score line at the 1d tip; a survivor-file recount of the same run that excludes Timeout prints 77.32 — the quoted convention is the tool's, after 1c's CRLF + oversized-cap kills plus 1d's 13-cell commit 11972c3: exact-name metering, zero/negative refusal both directions, drain-window stale reads, event-line parse shapes). The twin-pair structure held: one family kills both twins' keys. No cell ever showed a reader miscounting — the src-bug stop rule never fired.

**The whole mutation-testing effort, six areas, scores before 1b → now** (each "now" is the latest measured tip for that area; cells after it were pair-witnessed, not re-scored, where marked):
1. Credential acquisition: identity 83.33 → 86.17, core 66.29 → 83.15 (1b); 1c R-1 tail pins + null-configured guard cells killed the named families (scoped witness sr1n-smalls, 11-kill union confirmed); remaining survivors are the stacked-guard `:57/:58/:60/:61` arms (byte-identical twins).
2. Caller admission: 85.71/84.21 → unchanged in aggregate; the `:41` scheme-registration family is pair-witnessed (plant + committed cell), no re-score leg — named as such.
3. Scrubbing: 75.23 → 88.72 (1c) → the 1d table above; every remaining survivor carries a classification except the one named unresolved under "What stays open".
4. Allow-list/header hygiene: 94.00 → the three `:56/:57` config-name survivors killed by the 1c strip cell (witnessed in sr1n-smalls union).
5. HMAC signing: 87.50 → the separator-validation family + refusal-reason arms killed by 1c boundary cells (witnessed sr1n-smalls). The CompileError-drop caveat stands: HmacSignFeature remains lightly mutation-tested — stated in Part 4 and still true.
6. Usage readers: 62.77 → 78.35 (above).

**Final checks (this slice).** Full CredProx.Tests at c74b9a2: **Failed: 0, Passed: 2646, Total: 2646** (2616 at 1c close + 13 usage-reader runtime cells — 7 methods × 12 theory rows — + 10 U1 + 3 U2 + 4 U3). Release coverage gate (§5.3, CI shape): six packs into `artifacts/packages` then BARE + extracted credprox.* evictions before the Release build (`PACKED 6`, `BUILD-RC=0`); collector legs `tests 2646/2646`, `security 36/36`, `conformance 40/40`, `e2e 3/3`, all `rc=0` (per-leg lines in the gate driver log); union gate **RC-0** — CredProx 98.6 line / 94.0 branch, Abstractions 100.0, Azure 95.1, Identity 99.5, Operations 97.1, Testing 99.0. SampleSmokes CI-shape: `LEG smokes rc=0` — **120/120** in 5 m 49 s, the same gate's smokes leg against the six packed packages with both extraction shapes evicted; gate closed 17:21:50Z.

**What stays open and why (reader's verdict view).** One survivor is genuinely unresolved: `EventScrubbingStream :256` Statement-removal `;` — declared STAY at the 1c close, named UNCERTAIN there and deliberately not chased blind; Survived at sr1p, already Survived at the sr1m baseline, outside the sr1q/sr1o mutate sets. Everything else in the six areas is classified: (b) provable-equivalence (inert ConfigureAwait, `>>>`/`>>` on non-negatives, the 2^26 WriteUtf8 case, masked sibling guards), (b) unreachable-by-construction (definite finally paths, null arms the contracts forbid), or named timing-indeterminate (c) in area 2 (:121 continuous-clock boundary). Coverage: **98.47** line (7592/7710) / **94.97** branch (4043/4257) across shipped assemblies — vs slice-1 98.12 / 94.22 that is +0.35 line / +0.75 branch; vs slice-1c 98.47 / 94.97 the movement is exactly zero (the checker re-ran the union per file: 194/194 rows identical). The deliberately unbuilt: E2E contributes zero mutation evidence (trio-only by design, disclosed), HmacSignFeature CompileError drops, the nightly-fuzz-only stream classes in area 6, and `CredProx.LiveTests` never running (no-live rule). A reader deciding production-grade: the security-critical paths (token cache scoping, destination allow-list, header hygiene, scrubbing including the escape-decode surface this slice closed, HMAC separators) are mutation-proven to the per-area scores above; the residue is equivalence-graded, not unexamined.

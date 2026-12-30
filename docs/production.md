# Production checklist

What to configure, what to watch, and what to leave on when you deploy CredProx.
Written for operators. Every name below is a real option, config key, meter or method —
`ProductionDocGuardTests` fails the build when a `CredProx:`-rooted key or an `AddCredProx…`
call in this page stops existing at source. For rotating credentials see
[docs/operations/credential-rotation.md](operations/credential-rotation.md); for the usage
meter instruments and tags see [docs/operations/metrics.md](operations/metrics.md); for version
steps see [docs/upgrading.md](upgrading.md); for the machine, network and process hardening
around the host see [docs/secure-hosting.md](secure-hosting.md).

## 1. Hosting

- **TLS is your edge's job; validation is the library's.** A destination `Template` must be
  an absolute http(s) address — anything else refuses startup (the destination binder). The
  token-exchange and caller-token validators default `RequireHttpsMetadata = true` and refuse
  a plain-http `Authority`/`JwksUri` unless you explicitly opt out; the opt-out exists for
  loopback test hosts, not production (ADR-0003, `docs/adr/0003-token-exchange-require-https-metadata.md`).
- **Forwarded headers: configure them yourself.** CredProx reads no `ForwardedHeaders`
  options and sets none — nothing in the library calls `UseForwardedHeaders`. If you
  terminate TLS at a sidecar or ingress, add the ASP.NET Core forwarded-headers
  middleware in your `Program.cs` before anything that reads the request scheme or host.
- **Kestrel limits are host settings too.** CredProx ships no Kestrel or transport options
  and sets none; size `MaxRequestBodySize`, connection and timeout limits on the host. The
  pipeline streams and scrubs in rented buffers, so proxying large bodies does not scale
  allocation with body size — the exception is error normalisation, bounded by
  `CredProx:Errors:MaxNormalisedBodyBytes` (default 8192).
- **Inbound width and slow clients are host controls, not library gaps.** What CredProx
  bounds is per request: the pipeline streams and scrubs in rented buffers; an HMAC route
  with `BufferBody` holds the body at most `MaxBodyBytes` (default 1 MiB) and refuses more;
  caller budgets and `CredProx:Throttling` limit rates, and `MaxConcurrency`/`QueueLimit`
  bound outbound dispatch per cluster once a request reaches it. Three further bounds cap
  what a caller or a vendor pause can hold open at once: `Limits:MaxHeldInbound` on a
  caller (default the larger of 256 and the caller's per-window budget) bounds the
  inbound request windows one caller holds simultaneously;
  `CredProx:Throttling:MaxPauseWaiters` (default 256) bounds the callers waiting out a
  vendor `429` cluster pause, which wait before any dispatch queue exists; and
  `CredProx:MaxAggregateBodyBytes` (default 256 MiB) bounds the measured request bytes in
  flight across the instance, on top of the per-stream `MaxBodyBytes`. Each answers its
  overrun with the existing problem shapes and a log line; 0 disables a bound. Set the
  width and the slow-client floor on the host: Kestrel's `MinDataRate` ends a dribble,
  `MaxConcurrentConnections` and the HTTP/2 `MaxStreams` cap the width, and
  `MaxRequestBodySize` caps size. (Audit NV3/NV13/NV14 settled exactly these as
  deployment facts: no library control replaces them.)
- **The Azure Container Apps shape** is `samples/AzureContainerApps`: `KeyVault__Uri` from
  the environment, the stock Key Vault provider at an explicit 30-second `ReloadInterval`
  (the provider's own default never polls a rotated value), `MapHealthChecks("/health")`,
  caller keys on every route.
- **Key Vault reload-poll failures are silent**: the configuration provider assembly has no
  logging dependency, so an unreachable vault or a refused secret after startup logs nothing —
  the last cached values keep serving. The only visible signal is a rotation that never lands;
  alert on staleness, and keep the explicit `ReloadInterval`.

## 2. Secrets

- Secrets reach config from one of three sources; **appsettings files committed to a repo
  are not one of them.** Use `secret:` references — `CredProx:Secrets:<name>` entries that
  hold the real value in Azure Key Vault, environment variables (`CredProx__Secrets__<name>`),
  or a key-per-file mount (`AddKeyPerFile`, as `samples/ADP` and `samples/MutualTls` do).
- In Key Vault the object name **is** the config key with the section separator doubled:
  the secret `CredProx--Secrets--<name>` lands as `CredProx:Secrets:<name>`
  (`samples/ADP`, `samples/AzureContainerApps`).
- Client certificates: a connection under `CredProx:Connections:<name>` reads exactly two
  keys — `ClientCertificate` and `ClientCertificatePassword`. The value may be a `secret:`
  reference; a PEM body starting `-----BEGIN` is detected, otherwise the value is a base64
  PFX (`ClientCertificateLoader`). A passwordless base64 PFX is the Key Vault certificate
  backing-secret format.
- Caller keys: `CredProx:Callers:<id>:Keys` entries carry `KeyId`, `KeyHash` —
  `sha256:<64 hex>` or a `secret:` reference — and optional `ExpiresAt`. The plaintext key
  never enters configuration; hashes are compared in constant time
  (`samples/CallerApiKey`).

## 3. Startup validation — what fail-closed means for a deploy

- The config topology under `CredProx:` is fixed: `Audit`, `CallerAuth`, `CallerToken`,
  `Callers`, `Connections`, `Credentials`, `Destinations`, `Errors`, `Health`,
  `KillSwitch`, `Metering`, `Presets`, `Resilience`, `Scrubbing`, `Secrets`,
  `Throttling` — plus the root-level `InboundKeyHeader`. Anything else under `CredProx:`
  refuses startup (`ConfigKeyValidator.RejectUnknownKeysAtStartup`); each section then
  validates its own
  contents, and the credential binders refuse a credential `Type` whose package is not
  registered, naming the package to add (the credential binder).
- Consequences to plan for: a typo or an inert section **fails the container at startup**,
  it does not silently ignore. A deploy that cannot validate never receives traffic — that
  is the intended behaviour; the exception message names the section, key and rule. The
  same validators ride live configuration reloads, and a rebind that fails keeps the last
  good registry serving (so a bad live edit degrades to stale-but-safe, never to open).
- A host that configures `CredProx:Throttling`, `CredProx:Resilience` or `CredProx:Health`
  without the `CredProx.Operations` package fails startup naming the package — those
  features moved out of the core in 0.12 (ADR-0005). Caller keys ride the core from 0.15
  (ADR-0007): `CredProx:Callers` configured with no authenticator registered still fails
  startup, naming the registration call. Caller-token validation rides `CredProx.Identity`.
- `CredProx:Scrubbing:FailClosed=true` with `CredProx:Scrubbing:Enabled=false` fails
  startup naming both keys: with scrubbing off nothing is inspected, so the fail-closed
  knob could refuse nothing — the combination was inert and silent.

## 4. Health, metrics and audit

- Wire the checks: `.AddOperations()` (the `CredProx.Operations` package) registers the
  built-in probes (`TokenObtainableProbe`, `CertificateExpiryProbe`) and a check named
  **`credprox`** when a `CredProx:Health` section is present.
  With `CredProx:Health:Enabled=false` neither the probe loop nor the check is registered —
  off means off (ADR-0006). `CredProx:Health:ProbeInterval` (default 5 min) and
  `CredProx:Health:CertWarningDays` (default 30) bound the loop and the expiry warning.
  `CredProx:Health:ProbeTimeout` (default 10 s) bounds each probe: one that has not
  answered by then is reported Unhealthy ("the probe timed out after 10 s") and the round
  moves on, so a hanging token endpoint cannot freeze `/health` at its last result.
- One meter scope: meter name **`CredProx`** (version 0.1.0), instrumented:
  `credprox.token.cache` (hit|miss), `credprox.token.fetches` (success|failure),
  `credprox.token.fetch.duration` (seconds), `credprox.caller_throttle.rejections` (429s),
  `credprox.killswitch.rejections` (503s), `credprox.throttle.rejected`,
  `credprox.throttle.paused`, `credprox.resilience.retried`,
  `credprox.resilience.circuit_opened`, `credprox.certificate.days_to_expiry` (days),
  `credprox.health.status`. The activity source `CredProx` emits `token.fetch` spans.
  A `CredProx:Metering` section adds `credprox.requests`, `credprox.request.bytes`,
  `credprox.response.bytes` and the two `credprox.usage.*` token counters — full instrument
  and tag reference in [docs/operations/metrics.md](operations/metrics.md).
- Audit: a `CredProx:Audit` section turns the audit log on — the core entry
  (`services.AddCredProx(builder.Configuration)`) arms it with no setup call — writing
  one record per admitted request
  to the logger category **`CredProx.Audit`** at `Information`. `CredProx:Audit:SinkTimeout`
  (default 5s) bounds a slow sink; `RedactHeaders` and `RedactJsonFields` add to the
  built-in sensitive sets, `IncludeHeaders` opts safe headers in (`CredProx:Audit:*`).
  The seam for shipping audit elsewhere is `IAuditSink`.

## 5. The kill switch

- `CredProx:KillSwitch` has exactly two keys, both lists of ids: `Clusters` and `Callers`.
  A disabled caller gets **503 `credprox.caller_disabled`**, a disabled cluster
  **503 `credprox.vendor_disabled`** — on an anonymous route a disabled cluster is still
  killed, and the caller check runs first so the code is the more specific one
  (`KillSwitchFeature`, tests in `tests/CredProx.Tests/KillSwitchTests.cs`).
- It rebinds on configuration reload, so dropping an id from the list re-admits without a
  restart; a malformed edit (misspelled key, blank id, value instead of list) is refused
  at startup and at every rebind, keeping the previous switch serving.
- Every refusal increments `credprox.killswitch.rejections` with `credprox.kind`
  (`caller` or `cluster`) and the id. The kill switch is core policy: it has no off switch.

## 6. Scrubbing and error normalisation — on by default, priced off

- Response scrubbing (`CredProx:Scrubbing:Enabled`, default `true`) keeps secrets from
  vendor bodies reaching callers; error normalisation (`CredProx:Errors:Enabled`, default
  `true`) replaces vendor error bodies with CredProx problem shapes. Turning scrubbing off
  while normalisation stays on lets unscrubbed vendor bytes into the `vendor_detail` field
  of normalised errors — that combination is documented in ADR-0006; the safe pair is both
  on, or off together with eyes open.
- Fail-closed scrubbing (`CredProx:Scrubbing:FailClosed`, default `false`): a response the
  scrubber cannot inspect — the classes listed in §11, which
  include a body in a charset the matcher cannot read (the `utf-16`/`utf-32` family,
  stateful or unknown names; readable ASCII-compatible charsets are scrubbed normally)
  — is refused with a
  `credprox.response_uninspectable` problem response instead of forwarded, error
  responses included: a refused 2xx/3xx answers `502`, a vendor 4xx/5xx keeps its
  status, and a response with no body (empty, `HEAD`, a bodiless redirect) is never
  refused — a declared non-zero `Content-Length` counts as a body except on a `HEAD`, where the method alone decides. Turn it on when an
  echoed credential inside an unopened body is the worse outcome; a refusal logs one
  warning saying the body was refused and naming the class and route, and the
  once-per-route-and-shape pass-through warning stays only on responses that really
  forwarded.
- Per route, the YARP metadata `CredProx.ErrorNormalisation` with value `off`
  (case-insensitive) forwards vendor error bodies byte-identical; any other value —
  including a misspelling — normalises like every other route.
- Normalisation reads at most `CredProx:Errors:MaxNormalisedBodyBytes` of a body; beyond
  the cap the body is refused rather than buffered. These are the only two switches that
  turn pipeline protections off (tightening knobs like `FailClosed` only add refusal):
  header hygiene, credential attach, the operation allow-list, the kill
  switch and refresh-on-401 have no off switch and stay non-replaceable (ADR-0006).

## 7. Logging levels that never leak

- The caller-key header (`CredProx:InboundKeyHeader`, default `X-API-Key`) is stripped from
  every outbound request whatever the route; the caller-auth header (`CredProx:CallerAuth:HeaderName`,
  default `X-CredProx-Key`) never travels upstream (`HeaderHygieneFeature`). The caller's own
  `Authorization` and `Cookie` are stripped by default on every route — a route that must
  forward them opts out with YARP metadata `CredProx.CallerHeaderStrip = "off"`
  (case-insensitive; any other value strips like every other route). The credential
  CredProx attaches is placed after the strip, so the vendor's own `Authorization` is
  never affected. Key material
  is absent from logs and audit by construction: literal hashes are never echoed, the
  `secret:` indirection keeps plaintext out of configuration dumps, and audit redacts the
  built-in sensitive sets (`tests/CredProx.Tests` pin both the strip and the absence).
- A caller key may also arrive in a query parameter where the caller opts in with
  `CredProx:Callers:{id}:QueryParameterName` — off by default, and weaker than the
  header: URLs reach proxy and server logs, so use it only for clients that cannot send
  headers (Power Query's `ApiKeyName` credential shape, for example). The configured
  header wins when both are present; a duplicated parameter name is refused, never
  guessed at; the parameter is stripped from the outbound URL before forwarding —
  segment names are decoded the way the request parser decodes them (a literal `+` is
  a space, percent escapes are decoded) and the configured name is validated at startup
  to URL-unreserved characters (`A-Za-z0-9-._~`), so a configured name never needs an
  encoding the two readers could disagree about — and its value never appears in
  CredProx's own log lines or the problem body. Two boundaries worth knowing: across
  callers the candidate names are considered in ordinal order and the first name the
  request presents is the one read, and the option binds from the configuration
  registry only (`CredProx:Callers:{id}:QueryParameterName`) — never from anything
  per-request. The URL itself still reaches whatever request logging the host runs —
  ASP.NET Core logs the request line at `Information` — which is exactly why the option
  is off by default and meant for clients that cannot send headers at all.
- Recommendation, not library behaviour: keep production at `Information` or above and
  never log full configuration; `Debug`-level lines from ASP.NET Core and YARP can carry
  headers and URLs you would not want in a log pipeline. The audit record is the designed
  place for per-request facts, with your `RedactHeaders`/`RedactJsonFields` lists in front.

## 8. Container hardening for the ACA shape

- Follow `samples/AzureContainerApps`: no secrets in the image or in committed config, one
  environment-injected `KeyVault__Uri`, managed identity for vault access, explicit
  `ReloadInterval` (30 s there; the stock provider default never polls, so rotation without
  a reload interval waits for a restart), internal-only ingress, caller keys on every route,
  and `/health` wired to the `credprox` check for the platform probe.
- If you mount secret files instead of the vault, use key-per-file (`AddKeyPerFile` needs
  an absolute directory; one file per key, file name = key — the `samples/ADP` and
  `samples/MutualTls` shape) and rotate by replacing the file, which fires the same
  rebind path as everything else (`docs/operations/credential-rotation.md`).

## 9. Running several instances

- **Each instance is self-contained.** The token cache is a process singleton
  (the core entry's `InMemoryTokenCache`, instance state only — there is no
  shared or distributed cache backend and nothing coordinating refresh across
  processes). N instances mean N vendor token streams: every instance fetches and
  refreshes its own copy of each `(credential, partition)` token. Size the vendor's
  rate limits against N times the single-instance fetch rate before scaling out
  (`tests/CredProx.Tests/InMemoryTokenCacheTests.cs` pins single-flight and expiry
  inside one instance; multi-instance behaviour is not tested — measure your own).
- **One token-lifetime rule for every token provider.** `OAuthClientCredentials`,
  `TokenExchange` and `JwtAssertion` read the response's `expires_in` (RFC 6749 §5.1:
  recommended, a lifetime in seconds; the field name is configurable where the type has
  `ExpiresInField`, and messages name the configured field). Absent or JSON null: the
  credential's `DefaultLifetime`, silently. `0` or an empty string: `DefaultLifetime`
  with one warning per credential. Negative, non-finite (`Infinity`, `NaN`),
  thousands-grouped (`"1,000"`) or any other non-numeric string: the response is rejected
  (`credprox.credential_unavailable`, nothing cached). Over 24 hours: capped at 24 hours
  with one warning per credential, and that includes `JwtAssertion`'s absolute
  `ExpiresAtField` and the Azure `TokenCredential` type's absolute `ExpiresOn`.
  `JwtAssertion` consults a usable `ExpiresAtField` before applying the rule to an
  unusable `expires_in`. `DefaultLifetime` must be positive and is never capped.
- **Refresh timing is identical in every instance and unjittered.** Defaults:
  refresh at 80 % of lifetime (`RefreshFraction`) with a 30 s `Skew`, and a failed
  fetch remembered for a 5 s `NegativeCacheTtl` (`TokenCacheOptions`). These are
  code-only knobs — configure them through `services.Configure<TokenCacheOptions>`;
  the type has no `CredProx:` section. With steady traffic, instances that started together
  reach their refresh points near-simultaneously — each entry's refresh time is
  computed from its own acquisition start, so a fleet that started minutes apart
  keeps refreshing minutes apart; that burst is the vendor's problem only if it is
  rate-limited, and a broken credential makes every instance retry within seconds
  because of the short negative TTL.
- **The tracked-key table is capped.** Every `(credential, partition)` entry is tracked
  only while it holds something servable: once the table passes
  `TokenCacheOptions.MaxTrackedKeys` (default 10 000, code-only knob like the others
  here), entries that hold nothing servable — expired token, expired negative entry,
  cleared by `Invalidate` with no fetch in flight — are swept on the next fetch. Keys
  that are actually serving are never dropped, so the table exceeds the cap only by the
  keys live at that moment; `0` disables sweeping, for hosts that bound key cardinality
  themselves.
- **The health probe adds its own per-instance traffic.** With `CredProx:Health:Enabled`
  (default `true`) the `TokenObtainableProbe` obtains tokens through the same cache
  path on every `CredProx:Health:ProbeInterval` tick (default 5 min), per instance.
- **Budgets are enforced per instance, so fleet totals multiply.** `CredProx:Throttling`
  limits are "per cluster, never global" and live in an in-process fixed-window
  limiter; caller budgets (`CredProx:Callers:<callerId>:Limits`, refusal
  `429 credprox.caller_throttled` with `Retry-After`) likewise. To give a caller
  100 req/s across N replicas, configure `100/N` per instance. `CredProx:Resilience`
  retry and breaker state is per instance too — a flapping vendor can open N
  independent breakers.
- **The kill switch lands per instance, at each one's next request.** Every instance
  rebinds `CredProx:KillSwitch` on config reload, so a push that reaches all
  instances disables all of them without a restart (`KillSwitchRegistryProvider`);
  it does not cancel a request already forwarded — in-flight work completes.
- **Live reload covers exactly five areas: Credentials, Callers, KillSwitch,
  Destinations, Connections** — each registry rebinds on the configured secret
  source's change token and keeps the last good one serving when a rebind is
  refused, and the caller key table reloads with the caller registry
  (`CredProx:Callers:<callerId>:Keys`). That source is the configuration by
  default, so reloads land. `secret:` values resolve from a snapshot the secret
  source keeps current itself - re-captured when a configuration load completes,
  refreshed on reads, never from live configuration - so on a failed load (no
  signal fires) the previous registry AND its secrets are kept (minting
  included); a good reload's rotation and removal land at its rebind. On top of
  that, the **completeness hold** (`ConfigurationCompleteness`) covers the shape a
  failed file load only half-signals: while a watched config file fails to load, any
  *other* provider's reload still fires the root token, and a rebind then would rebuild
  the registries without the broken file's entries. CredProx observes each file source's
  load failure (host handlers kept and called), logs one Error, freezes rebinds and the
  snapshot together while the file stays broken (one Warning for the episode), and when
  every file has loaded cleanly again - detected through each provider's own reload token,
  checked lazily - logs one Information line and resumes normally. Out of scope: non-file
  providers, whose failures keep their data (the Key Vault provider serves last-polled
  values through a failed poll, so there is nothing to hold), and non-root configurations,
  where the hold is inactive and says so once at startup (§10). The hold reaches the **YARP route table** too: `AddCredProx` wraps the proxy
  configuration providers registered before it, so while a watched file stays broken YARP keeps
  serving the last complete route table and fires exactly one reload when every file loads
  cleanly again - route edits made in the fix land with it; two Information lines mark each
  episode (hold inception naming the held route count, and release), an initial load is never
  held, and a provider registered after `AddCredProx` is named at startup as not protected. What the hold does **not** cover: other
  consumers of the same file - the host's own `IOptionsMonitor` bindings and any other library
  reading it rebind from the cleared data. Keep host settings that must survive a broken file
  out of that file, or apply the same hold pattern there. All five registries additionally
  watch the configuration reload token when their secret source does not already cover the
  configuration: a host that replaces the secret source with one that does not fire on
  configuration reload therefore still sees configuration edits land for every area, and a
  configuration-backed host still rebinds each registry once per reload. A refused rebind
  logs one Error per registry with the reason when it is known to be value-free (the
  validation failures, or a CredProx exception's message, both naming keys and ids only) and
  only the exception type for anything else (a host secret source, IO, the runtime), whose
  message can carry values.
  Everything else is read once at startup: `CredProx:Scrubbing`, `CredProx:Errors`,
  `CredProx:Audit`, `CredProx:Health`, `CredProx:Throttling`, `CredProx:Resilience`,
  `CredProx:CallerAuth` and `CredProx:CallerToken` — changing those across a fleet
  needs a rolling restart (reload tests: `tests/CredProx.Tests/ConfigReloadIntegrationTests.cs`).
- **In containers the mount shape decides whether reloads arrive at all.** A single-file bind
  mount or a ConfigMap `subPath` mount replaces the file behind the watcher's back: the watched
  inode is swapped, no change event reaches the .NET file watcher, and live reload is silently
  dead while everything works on the host. Mount the **directory** containing the file, or set
  `DOTNET_USE_POLLING_FILE_WATCHER=1` (both verified on Docker with .NET 10). A reload that
  "never fires" in a container is a mount problem before it is a provider problem.

## 10. A bad config save — what the library does

A malformed save to a JSON config file is silent by default: the file provider
clears that file's data, calls its `OnLoadException` hook, and rethrows — with
no subscriber the operator sees nothing. And silence used to be the smaller
half: while the file stayed broken, the *next unrelated* configuration reload
(a Key Vault poll tick, any other provider) fired the change token, and
CredProx rebinds then would rebuild the registries from the configuration
missing that whole file — silently dropping the credentials defined in it,
whose `secret:` references then resolved to null.

CredProx now detects an incomplete configuration itself and holds its last
good state until it is complete again (`ConfigurationCompleteness`). It chains
an observer onto every file source's `OnLoadException` — a handler the host
already set is kept and called — and walks chained roots and picks up files
added after `AddCredProx`. On a failed load: one Error line naming the file and
the error type. While the file is broken: every registry rebind is skipped and
the `secret:` snapshot is frozen — the previous registries AND the secrets they
resolve keep serving — announced once at Warning, not once per reload. A file
counts as complete again only when its own reload token has fired, which
happens only after a successful load; recovery is checked lazily, so change
callback order proves nothing. When the last broken file recovers: one
Information line, then rebinds and recapture resume normally. Two edges are
stated rather than hidden: a configuration that is not a root cannot surface a
file failure, so the hold is inactive there and says so once at startup; and
non-file providers are out of scope because their failures keep their data (a
Key Vault provider serves its last polled values through a failed poll).

The hold extends to the YARP route table when the proxy configuration comes
from a watched file: `AddCredProx(IReverseProxyBuilder)` wraps the proxy
configuration providers registered before it, so while a file stays broken YARP
keeps serving the last complete route table, and recovery fires exactly one
reload that applies it — route edits made in the fix land with it. Two
Information lines mark each episode, naming the held route count: one when the
hold begins, one when it releases. A provider
registered after `AddCredProx` is named at startup as not protected. What the
hold does not cover: other consumers of the same file — the host's own
`IOptionsMonitor` bindings and any other library reading it — rebind from the
cleared data; keep host settings that must survive a broken file in another
file.

You can still add your own `OnLoadException` handler — CredProx keeps and
calls yours, and a handler you assign after CredProx armed is chained onto
again at the next configuration change (until then, the hold still engages on
the cleared data itself). Setting `context.Ignore = true` does not bypass the
hold: `Ignore` only stops the exception. By the time the callback runs the
provider has ALREADY cleared the file's data, and the reload it lets through
fires the change token against a configuration missing the whole file, so
CredProx records the failure and holds exactly as without `Ignore`, keeping the
last good registries, secrets and routes. That reload does not count as a
recovery; the next clean load of the file releases the hold.

A required file (`optional: false`) that reloads on change and is deleted at
runtime also holds, until its data is loaded again: .NET reloads a deleted
file as empty without an error. The file reappearing on disk is not enough on
its own; if the watcher misses the recopy, CredProx reloads that provider once
itself (logged at Information) and releases after that load. A file with `reloadOnChange: false` never reloads, so it
keeps its data and its absence from disk does not hold. `tests/CredProx.Tests/ConfigurationCompletenessHoldTests.cs`
asserts all of it — hold, recovery, two files recovering one at a time, host
handlers, callback order, chained roots, late-added files;
`tests/CredProx.Tests/YarpRouteTableCompletenessHoldTests.cs` covers the route
table — routes keep serving through the tick, recovery reloads once and applies
the fix's edits, good edits apply as before, a late-registered provider is
warned as unprotected, and hosts without a file source pass through unchanged;
`tests/CredProx.Tests/ConfigLoadFailureRecipeTests.cs` keeps the host-handler
shape and the `Ignore = true` negative control.

## 11. What response scrubbing can and cannot inspect

- **Response scrubbing inspects text-like bodies.** A response whose media type is
  `application/octet-stream` or another non-text type, that carries no media type,
  that arrives with an unknown or chained `Content-Encoding`, or whose declared
  charset the matcher cannot read (the `utf-16`/`utf-32` family, a stateful name like
  `iso-2022-jp`, or an unknown name — the readable ASCII-compatible charsets `utf-8`/`utf8`,
  `us-ascii`/`ascii`, `iso-8859-1` through `iso-8859-11` and `iso-8859-13` through
  `iso-8859-16` (there is no iso-8859-12), and `windows-1250` through `windows-1258`,
  matched by exact published name, are inspected like any other body) is
  forwarded byte-identical — an echoed credential inside such a body reaches the
  caller, and an event-stream boundary can split an echo across events; each class
  logs one warning per route. The matcher reads UTF-8/ASCII bytes: a secret that
  contains non-ASCII characters is matched only in its UTF-8 bytes. Alias spellings such as
  latin1, l1, iso8859-1 and cp1252 are not on the readable list. With the fail-closed option
  they are refused; in the default mode their bytes are searched as-is, which finds a plain
  ASCII echo but is not guaranteed. Declare the canonical name. The gate reads the DECLARED
  charset, never the bytes: a response that misreports its charset is not detected.
  `CredProx:Scrubbing:FailClosed=true`
  (default `false`) refuses those responses instead of forwarding them: a
  `credprox.response_uninspectable` problem response replaces the body, a refused
  success or redirect is answered `502`, and a vendor 4xx/5xx keeps its status; a
  refusal logs one warning that says the body was refused, naming the class and the
  route. A response with no body — an empty body, a `HEAD` response, a bodiless
  redirect — is never refused (a declared non-zero `Content-Length` counts as a
  body except on a `HEAD`, where the method alone decides), so redirects keep working with the option on. `FailClosed` requires
  `CredProx:Scrubbing:Enabled=true`; the combination with scrubbing off is rejected
  at startup.
- **Header and trailer names are not scrubbed — values are.** Response scrubbing replaces
  a secret found inside a response header or trailer value; the names themselves are not
  matched against the secret set. A secret that a vendor puts in a header or trailer
  *name* is forwarded as it arrived; name coverage is outside the current scrubber.
- **The caller's own `Authorization` and `Cookie` do not ride to the vendor.** Header
  hygiene removes them — alongside the presented credential, the caller-auth key and
  the partition header — on every route; the credential CredProx itself attaches fills
  the vendor's `Authorization` slot after the strip, and the caller's other headers
  flow unchanged. A route that genuinely needs the caller's own `Authorization` or
  `Cookie` opts out with route metadata `CredProx.CallerHeaderStrip = "off"`; YARP's
  `RequestHeaderRemove` transform (one entry per header) remains the opposite door —
  both proven end-to-end in the test host.

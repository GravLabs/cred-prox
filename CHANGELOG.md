# Changelog

All notable changes to CredProx are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/spec/v2.0.0.html). Pre-1.0, the public API may
change between minor versions; `[Experimental]` APIs may change at any time.
For package id moves and per-version migration steps, see
[docs/upgrading.md](docs/upgrading.md).

## [Unreleased]

## [0.24.0] - 2027-01-02

### Breaking
- **Compatibility shims are gone (owner: the library had no users).** The three-argument
  `DefaultCallerTokenMapper` constructor is removed (a CP0 removal against the 0.23.0
  baseline, recorded in the Identity suppressions); CredProx.Operations no longer
  refuses the removed pre-0.24 usage-route key itself — a stale key is now simply an
  unclaimed route-metadata key, warned by default and refused under
  `CredProx:RouteMetadata:UnknownKeys=Refuse`; the removed built-in presets' "was removed
  in 0.4.0" message is gone (an unknown preset gets the plain error); and the
  token-exchange mode error no longer names the removed Entra OBO mode.
- **Presets are removed entirely (owner: cut presets entirely).** The
  `IPresetSource` contract leaves CredProx.Abstractions (a CP0 removal against the
  0.23.0 baseline, recorded in the Abstractions suppressions); the `CredProx:Presets`
  section and the credential `Preset` key are gone — a credential that names a preset
  now fails startup and reload as an unknown key, and hosts contribute no preset
  sources. Vendor setups are plain configuration, as every sample already is.

### Added
- **Public credential-type registration.** `AddCredProxCredentialType<TProvider, TOptions>(typeName)`
  is public (experimental): any plugin registers a credential type by name. `CredProx.AI`
  now creates its own `CredProx` meter on its assembly version, binds its settings with
  standard configuration binding under the same unknown-key refusal, and reaches no core
  or Operations internal: its `InternalsVisibleTo` entries are gone.
- **Public provider-refusal hook.** `CredProx.Abstractions` gains
  `CredentialRefusalException(statusCode, problemCode, title, retryAfter)`: a credential
  provider refuses a request without a vendor call and the caller receives exactly that
  status, `credprox.*` code and `Retry-After`. The attach step validates what the plugin
  sends — status 4xx/5xx, code in the shipped `credprox.*` shape — and anything else falls
  back to `502 credprox.credential_unavailable`. The internal `ProviderRejectedException`
  is removed; the key pools use the public type. See docs/extending.md.
- **Observability instruments (slice D).** The `CredProx` meter and activity source gain
  the instruments CredProx alone knows: `credprox.pipeline.duration` (the overhead of
  CredProx's own request features before forwarding, tagged by route and outcome, and
  never moved by the upstream call), `credprox.requests.refused` (every problem response,
  counted once at the single short-circuit point, tagged by problem code, route and
  caller), `credprox.config.reloads` plus the `credprox.config.generation` gauge (reload
  outcomes and the current generation), and `credprox.scrub.redactions` (redactions
  tagged by route and credential name, never by value). The request activity is enriched
  with route, caller, credential, destination and outcome tags; `credential.exchange`
  spans the credential-endpoint wire calls. The meter and source version now comes from
  the assembly's informational version instead of a hard-coded `0.1.0`. Every refusal
  logs once at Information under EventId 7001. See
  [docs/operations/observability.md](docs/operations/observability.md).
- **Per-caller model allow-list.** `CredProx.AI` gains the model allow-list: a route
  opts in through the `CredProx.AI.Models` route metadata, whose value names the form —
  `body` (the JSON body's `model`, top level only) or `azure-deployment` (the deployment
  segment of the Azure OpenAI path the vendor receives; the body is never read). Any
  other value is refused at startup and on every reload. The model must be on the
  caller's list under `CredProxAI:Models:Callers:{callerId}` (exact, case-sensitive
  names; a trailing `*` allows a prefix) or the request answers
  `403 credprox.model_not_allowed` before the credential is attached. The opt-in is
  checked first: a route that opts in never forwards unchecked, and a request with no
  caller identity (an anonymous route, or a host with no callers) is refused with reason
  `no_caller`. It fails closed on an unlisted caller while
  `CredProxAI:Models:UnlistedCallers` refuses (the default), and on an oversized,
  unparseable, non-JSON or compressed body, a duplicated `model` key and a request
  naming no model. The body is read under the aggregate bound and replayed unchanged
  with every content header except the framing ones.
- **Credential key pools.** `CredProx.AI` gains the `KeyPool` credential type: several
  API keys for one vendor under one header name, rotated round robin over the healthy
  keys. A key the vendor answers `429` for cools down for the response's `Retry-After`
  (delta-seconds or HTTP-date) or the pool's `CooldownSeconds` default; later requests
  skip cooled keys, and when every key is cooling the caller answers
  `429 credprox.key_pool_cooled` with the shortest remaining `Retry-After` and no vendor
  call. Keys are named by their position in the pool — never by value — in logs, metrics
  and audit. Cooldowns survive a configuration reload for the positions whose secret
  reference did not change, and reset for a position whose reference did. Static keys
  only; OAuth pools can follow once the need is clear.
- **Route-metadata claim check.** The core refuses or warns about route metadata keys
  under the `CredProx.` prefix that no registered feature claims: one warning per
  unclaimed key at startup and on every reload by default, refusal under
  `CredProx:RouteMetadata:UnknownKeys=Refuse`. Packages and the core declare the keys
  they claim through `IRouteMetadataClaims`.

### Changed
- **Token-usage metering moves to the new CredProx.AI package.** The OpenAI and
  Anthropic usage readers (JSON and SSE), their walker and the fail-closed
  usage-format check move out of CredProx.Operations behind the public
  IUsageReader; the generic metering leg (requests, bytes) stays in Operations and
  its metric names and tags are unchanged. Add `.AddAi()` to the builder chain to
  get the readers; a host that never calls it keeps metering without token usage,
  exactly as before the move.
- **The usage-route metadata key is renamed.** `CredProx.Metering.Usage` becomes
  `CredProx.AI.Usage`; a route still carrying the old key fails the configuration
  load at startup and on every reload with a message naming the new key.
- **The new package has no API baseline yet.** ApiCompat validation is off for
  CredProx.AI until the first published release drops its baseline in place.

## [0.23.0] - 2027-01-01

### Features
- **Connection upgrades pass through with the request governance applied.** A
  WebSocket or other upgrade request carries caller authentication, the operation
  allow-list and the credential attach, and the vendor sees the credential on it.
  While response scrubbing is enabled the proxy refuses the upgrade with `403`
  and `credprox.upgrade_refused` rather than silently leaving the frames
  unredacted; the production guide and the WebSocketEcho sample state what each
  feature does and does not see on an open socket.

### Security
- **A failed reload now holds every reloading registry.** When one part of a reload
  fails after another registry already committed, the shared hold gate marks every
  registry unbound until each rebinds the current configuration again, so a new
  generation can no longer serve behind an old proxy configuration. Each request
  also takes one generation snapshot of the credential and destination registries,
  an unpartitioned vendor 429 pause is scoped by the route's credential, a
  usage-metered route with scrubbing off meters the decompressed body of an encoded
  response, the SSE usage reader scans each event once, and a cluster that drops its
  connection releases its stale certificate lease.
- **A host that started open now enforces the callers a live reload adds.** The
  caller stage was registered only when a caller with a key existed at startup, so a
  host started with no callers stayed open after a reload added them. The stage is
  now registered from the first request: with no callers configured, requests pass
  through and tag anonymously exactly as before; once a caller exists, a keyless
  request is refused with 401 until a caller authenticates.
- **The caller-token validation backchannel keeps its redirect guard on a host that
  registered its own JWT bearer first.** The guard's post-configure now runs before
  the framework's own build, so the validation client never rides a
  redirect-following transport.
- **Configured claim-name lists replace the defaults instead of extending them.** A
  configured `ClientClaimNames` or `ScopeClaimNames` list is now the only list
  consulted, so an excluded claim stays excluded.
- **Token client ids are matched verbatim.** A case variant of a listed id no longer
  matches; Entra emits them lowercase and a loose match would hand one caller's token
  to another that differs only in case.
- **Scalar caller keys written as blocks are refused.** A `Route`, name, query
  parameter name, permits, interval or held-inbound limit written as a block bound as
  absent, silently widening the caller's access; it is now refused at startup and on
  every rebind.
- **The caller-key table is built from the validated configuration snapshot.** A
  refused or never-accepted rebind can no longer put its keys into the table.
- **The token-exchange cache key carries the inbound client and scopes.** Two
  inbound tokens for the same subject but different clients or scopes no longer
  share one exchanged token, so the first exchange cannot answer the second
  caller's request.
- **The token clients keep no cookie jar.** A cookie shared across credentials or
  partitions let one caller's session answer another's token fetch; both the
  connection-scoped and the shared token clients now disable cookies.
- **The refresh and resilience retry buffers stay inside the aggregate body
  bound.** A buffered copy outside the bound let one request hold more body than
  the whole proxy is allowed to measure; over the bound the body is never
  buffered and never retried.
- **The default token-cache invalidation is conservative.** A cache that cannot
  say whether the rejected entry still holds its value no longer force-drops it
  on every 401.
- **The HMAC signature rides the scrubber.** An echo of the signature back in a
  response is scrubbed like a credential.
- **The credential-header rejection names the header only.** The rejected value
  no longer travels in the exception text.
- **A non-JSON vendor error body is never parsed.** Parsing one decoded escapes
  the scrubber never checked, so the detail could carry a credential the
  scrubber missed.
- **A `_method` override on a credentialed route is refused, not stripped.** In the
  query string or an `application/x-www-form-urlencoded` body it overrode the
  operation after the allow-list check on upstreams that honour it; the request is
  now answered `403 credprox.method_override` when a decoded `_method` parameter is
  present — encoded names and a chunked body included — and the form body is
  inspected under the aggregate body reservation. A multipart body is not parsed:
  the residual is documented in the hosting guide.

### Changed
- **CI now runs a free analysis toolchain.** Every push and pull request runs
  OpenSSF Scorecard, an OSV-Scanner dependency scan, a gitleaks secret scan of the
  full history, and a ZAP baseline scan against a running QuickStart host with its
  vendor stand-in. The library and test projects also build with the full .NET
  security and reliability analyzers plus Meziantou.Analyzer and Roslynator, pinned
  as build-only packages, and the build treats every finding as an error.

## [0.22.0] - 2026-12-30

### Security
- **The scrubber holds back enough of the body to catch a credential whose first
  escaped character is split across reads.** A read boundary inside the secret's
  trailing escape (JSON `\uXXXX`, an HTML character reference) left the raw prefix
  emittable while the escape re-decoded it, so the credential could reach the
  caller in two pieces; the hold-back is now the raw floor plus the partial
  escape's length in both the byte-stream and the event-stream framing.
- **`JwtAssertion` no longer puts a hash of the signing key in the assertion header.** The
  `x5t#S256` and `kid` header values were a SHA-256 of the configured key material (the
  PKCS #12 blob or the PEM private key), so every exchange request carried a hash of secret
  material, and the thumbprint never matched the certificate Microsoft Entra has registered.
  With `SigningCertificate`, the header now carries `x5t` and `x5t#S256`: the SHA-1 and
  SHA-256 thumbprints of the certificate's DER bytes (RFC 7515 §4.1.7, §4.1.8), which Entra
  matches against the uploaded certificate. With a bare `SigningKey` there is no certificate,
  so the header carries no thumbprint. The header no longer carries a `kid` derived from the
  key material, in either mode. If your identity provider picks the verification key by
  `kid` (Okta and Auth0 do with several keys registered), set the new `KeyId` option to the
  id it registered for the key.
- **`JwtAssertion` keeps the certificate's private key in memory on Windows.** The signing
  certificate now loads with `EphemeralKeySet` on Windows, where the default flags wrote the
  private key to disk on every load. Linux and macOS keep their defaults.
- **A reload can no longer send a credential to a retargeted upstream.** YARP could apply a
  reload's route and cluster changes while the credential, destination or connection
  registry still served the previous configuration, because that registry's rebind failed
  or had not run yet. A route naming a `CredProx.Credential`, or a cluster naming a
  `CredProx.Connection`, now loads only once all three registries have bound the same
  configuration: a registry that has not yet seen the reload binds it first, and while a
  rebind has failed YARP keeps its previous route table. Startup is unchanged.
- **The secure hosting guide describes the state callers share.** The per-cluster circuit
  breaker counts every caller's failures, so one caller whose requests make the vendor
  fail or stall can open it for all callers of that cluster. This is by design; the new
  "State that callers share" section lists the settings that limit one caller's reach:
  caller budgets, the breaker settings per cluster, and a separate cluster per caller.
  It also covers `CredProx:MaxAggregateBodyBytes`: the bound is per instance and first
  come, first served, so one caller holding many buffered bodies can make other callers'
  buffered requests fail with `413`; set caller budgets and `Limits:MaxHeldInbound` so one
  caller's share stays well below it.
- **A caller allow-list written as a single value is refused.** `Operations`, an
  `Operations` entry, its `Methods` or `Paths`, `Limits`, `Limits:Clusters` or a
  `Limits:Clusters` entry written as one string (for example `"Paths": "/v1/reports/*"`,
  or the environment variable `CredProx__Callers__acme__Operations__0__Paths=/v1/reports/*`)
  used to bind as an empty list, which means no restriction. Startup and live reload now
  refuse it with an error naming the key; write it as a list or a block. A blank value is
  still read as absent.
- **The `caller:` partition reads only the caller CredProx authenticated.** It used to fall
  back to a `credprox.caller` claim on `HttpContext.User`, so on a route with
  `CredProx.Caller` set to `anonymous` a claim from host authentication could select a
  configured caller's vendor account. Such a request now has no partition and is answered
  `403 credprox.operation_not_allowed`.
- **The plain-text audit line quotes values that could forge fields.** A captured header
  value such as `x} caller=admin status=200` was written bare into the `CredProx.Audit`
  message, where it read as extra fields. A value holding a space, `=`, `,`, `{`, `}`, a
  quote, a backslash or a control character is now written in double quotes with `"`, `\`
  and control characters escaped; an empty value is written `""` and a literal `-` as `"-"`,
  so neither reads as the null marker. Plain values are unchanged, and so are the structured
  log properties.
- **`TokenExchange` refuses an http `Authority` or `JwksUri` written with backslashes.**
  With `RequireHttpsMetadata` on (the default), a value such as `http:\\idp.example/jwks`
  passed the https check, yet the URI parser reads it as `http://idp.example/jwks`. Any
  value with the `http:` scheme is now refused at startup and at fetch time.
- **Carried `credprox.*` claims are removed whatever their case.** When an authenticator
  hands its own principal over (a caller token does), CredProx removes any caller claims it
  already carries before adding the verified ones. The removal matched exact case only, while
  `ClaimsPrincipal.FindFirst` ignores case, so a token claim named `CredProx.Caller` could
  answer ahead of the verified caller for host code that read `HttpContext.User`.
- **A caller token that fails validation is refused, not skipped.** A bearer token with a
  bad signature, the wrong audience or an expired lifetime counted as no credential, so the
  next registered caller authenticator was asked. It now ends in `401
  credprox.caller_unauthenticated`, as the authenticator contract states, and the warning
  log names the reason `invalid`. A request with no bearer token is unchanged. If the
  caller-token authenticator is registered before another one, a request that carries a
  non-caller bearer token alongside that other credential is now refused.
- **The response scrubber reads every JSON media type.** A subtype that names `json` anywhere
  (`application/x-amz-json-1.1`, `application/jsonl`, `application/json-seq` and other
  vendor forms) is now text to the scrubber and the error normaliser, and its body is
  matched through JSON escapes. These bodies used to pass unscrubbed as binary, or were
  refused with `FailClosed` on.
- **Method- and URL-override headers no longer reach the upstream.** Header hygiene removes
  `X-HTTP-Method-Override`, `X-HTTP-Method`, `X-Method-Override`, `X-Original-URL` and
  `X-Rewrite-URL` on every route. An upstream that honoured one ran a method or path the
  caller's operation allow-list had not admitted, with the attached credential.
  `CredProx.CallerHeaderStrip=off` does not keep them.
- **A caller can no longer steer a response past the scrubber.** On a route that attaches a
  credential, with scrubbing on, the caller's `Accept-Encoding` is narrowed to `gzip`,
  `deflate`, `br` and `identity` (a request for `zstd` alone becomes `identity`), its
  `Accept-Charset` to the charsets the scrubber reads, and `Range` and `If-Range` are
  removed. A caller could otherwise ask for an encoding or charset the scrubber forwards
  unread, or fetch a reflected credential in pieces. The same narrowing keeps usage
  metering on such routes from being switched off with `Accept-Encoding`. `Accept` is not
  narrowed; see the production guide.
- **The scrubber matches credentials an encoder escaped.** In HTML and XML bodies it now
  reads through character references (`&#43;`, `&#x2B;`, `&plus;`), which HTML encoders
  use for the `+`, `/` and `=` of base64 keys. In `text/event-stream` events it now reads
  through JSON escapes, as it already did in JSON bodies. Such echoes used to reach the
  caller in an easily reversed form.
- **Refresh-on-401 no longer lets callers force token fetches.** An upstream 401 drops the
  cached token only if it still holds the value the rejected request carried, and one
  credential and partition is force-refreshed at most once every 30 seconds. Inside that
  window a 401 on the current token goes back to the caller without a fetch or a retry.
  A custom `ITokenCache` keeps the old unconditional drop until it implements the new
  `TryInvalidate` method.
- **Credential-endpoint responses are read through a 64 KiB bound.** Token, login,
  exchange, discovery and key-set responses were buffered whole, so an endpoint could make
  each acquisition allocate up to 2 GB. A larger body, declared or streamed, is now refused
  before it is buffered, on the shared token client and on every per-connection client.
- **`TokenExchange` with a direct `JwksUri` no longer refetches keys for every unknown
  `kid`.** A token signed with a key not in the cached set still evicts the set so a real
  key rotation heals on the next request, but at most once every 5 minutes per key-set
  URL. Before, every inbound token with a made-up `kid` cost a JWKS fetch.
- **A delegated caller token gets its client's scopes, not the user's app roles.** Microsoft
  Entra puts the signed-in user's app roles in `roles` on delegated tokens next to `scp`.
  With the default `CallerToken:ScopeClaimNames` order, `roles` won, so a client
  application consented only for some scopes was granted the operations its user's roles
  named. A delegated scope claim (`scp` or `scope`) now wins whatever its position in
  `ScopeClaimNames`; tokens without one still read `roles`.
- **A connection certificate that fails to load is no longer quoted in errors.** The
  startup and reload error for `CredProx:Connections:<name>:ClientCertificate` copied the
  loader's message, which quotes a literal PEM or base64 certificate value, key included.
  It now names the connection, the failure type and, for a `secret:` reference, the
  reference.
- **HMAC signing refuses a method that carries the configured separator.** An extension
  method is any HTTP token, so with a custom `Separator` such as `|` a caller could send a
  method like `GET|x` and move a component boundary in the canonical string. The method is
  now checked like the path, query and headers, and the request answers
  `credprox.canonical_ambiguous`.

### Added

- **`JwtAssertion` reads a password-protected `SigningCertificate`.** The new optional
  `SigningCertificatePassword` (a `secret:` reference or a literal) unlocks the PKCS #12
  blob. It is valid only with `SigningCertificate`, and it never appears in logs or errors.
- **`JwtAssertion` can send a `kid`.** The new optional `KeyId` is sent as the assertion
  header's `kid` with either `SigningKey` or `SigningCertificate`; with a certificate, `x5t`
  and `x5t#S256` are still sent alongside it.

- **`samples/Pagination`, an example extension.** A host whose `IPipelineFeature` follows
  RFC 8288 `rel="next"` links on opted-in GET routes and returns the merged items, with the
  credential on every page, same-origin next links only, and `MaxPages` and `MaxBytes` caps
  that end in a 502 problem response. It also carries a small `IRequestFeature` and
  `IResponseFeature`, which the new "Shaping requests and responses" section of
  `docs/extending.md` quotes.
- **CI on Windows.** A `windows-latest` job builds the solution, runs `CredProx.Tests`,
  `CredProx.SecurityTests` and `CredProx.ConformanceTests` on net10.0 and net11.0, packs the
  six packages with API compatibility, and runs the sample smokes that need no container.
  Every sample now has a `smoke.ps1` beside its `smoke.sh`, and a `.gitattributes` checks
  text files out with LF line endings on every OS.
- **`docs/testing-on-windows.md`, a hands-on Windows checklist.** The test suites, a fresh
  consumer project, `JwtAssertion` with a password-protected PFX and no persisted key, mTLS
  client certificates, live reload from different editors and the completeness hold, IIS
  in-process, a Windows service, key-per-file secrets, CRLF PEM files and the Azure
  credential type, each with its expected result.

### Changed
- **Problem documents carry their extension members at the top level.** Every
  `application/problem+json` body CredProx writes now puts `code` and the other members
  (`authorize_url`, `vendor_detail`, `response_class`, …) beside `type`, `title` and
  `status`, as the docs and RFC 9457 §3.2 describe; clients that read `extensions.code`
  must read `code`.
- **A bare number is no longer accepted for a TimeSpan setting.** .NET reads `"60"` as 60
  days, so startup (and a credential reload) now refuses a bare whole number and names the
  key, the value and the fix: write an explicit TimeSpan such as `00:01:00`, or `1.00:00:00`
  for one day. This covers caller `Limits:Interval` (top level and per cluster) and every
  TimeSpan option under `CredProx:Throttling`, `CredProx:Resilience`, `CredProx:Health`,
  `CredProx:Audit`, `CredProx:CallerToken` and the credential sections.
- **A vendor 429 on one partition no longer pauses the other partitions.** With
  `PauseOnVendorThrottle`, a vendor 429 with `Retry-After` paused the whole cluster for
  every caller. A request with an admitted partition now pauses only its route's credential
  and that partition on the cluster; other partitions and credentials keep flowing.
  Unpartitioned traffic shares one vendor quota and still pauses the cluster's
  unpartitioned traffic as before.

### Fixed
- **A configuration reload that changes nothing (for example a second file event for the
  same save, which Windows raises) no longer re-applies the proxy configuration.** The
  check is the whole configuration's data, not only its route table: a secret or certificate
  rotation changes the data while leaving the route table identical, and still re-applies so
  the new credential reaches new connections.
- **A client certificate replaced by a configuration reload is disposed once its
  connections retire, so on Windows its key no longer stays in the user's key store
  until garbage collection.**
- **A PEM `ClientCertificate` now works for mTLS on Windows; before, the TLS handshake
  refused its in-memory key.** SChannel cannot authenticate with the ephemeral key
  `CreateFromPem` hands back, so on Windows the loader round-trips the PEM-built
  certificate through PKCS#12 and re-imports it with the key in the user's key store.
- **A scrubbed response body disposed mid-read can no longer look complete.** When the
  response scrubbing stream was disposed on another thread while a read was copying
  scrubbed bytes, that read could return 0 (taken as a clean end of stream, so a truncated
  body passed as whole) or send part of the body twice. The read now finishes its copy
  normally, and the next read throws `ObjectDisposedException`.
- **`deflate` response bodies are read as zlib.** HTTP's `deflate` content coding is the zlib
  format (RFC 9110), but the scrubber and the error normaliser read it as raw deflate, so a
  real `deflate` body failed mid-response instead of being scrubbed. It now decodes, is
  scrubbed and is forwarded decompressed like `gzip` and `br`.
- **The `TokenCredential` type re-mints its token after a `Scope` reload.** The cached
  token was keyed without the options, so after `Scope` changed the proxy kept attaching
  the token minted for the old scope until it was due for refresh (up to 24 hours).

## [0.21.0] - 2026-12-30

### Changed

- **One token-lifetime rule for every token provider.** `OAuthClientCredentials`,
  `TokenExchange`, `JwtAssertion` and the Azure `TokenCredential` type now treat a token's
  stated lifetime the same way. Absent: `DefaultLifetime`, no warning. `expires_in` of `0`
  or an empty string: `DefaultLifetime` with one warning per credential (`TokenExchange` and
  `JwtAssertion` used to fall back to it silently for `0`). Negative, non-finite,
  thousands-grouped or other non-numeric values: the response is rejected. Over 24 hours:
  capped at 24 hours with one warning. `JwtAssertion` still tries `ExpiresAtField` first.
- **Lifetime messages name the configured field.** When `ExpiresInField` is renamed,
  `TokenExchange` and `JwtAssertion` rejections and warnings name that field instead of
  `expires_in`, and `JwtAssertion` rejections say what was wrong (thousands-grouped,
  non-numeric, non-finite) instead of a generic "invalid".
- **`CredProx:CallerAuth` and `CredProx:CallerToken` report every unknown key at once.**
  Both sections now use the same unknown-key check as the rest of the configuration: one
  startup error lists every unknown key, in the same wording the other sections use, where
  before startup stopped at the first one. The check is also stricter in the same way as
  elsewhere: a nested block under a single-value key (`CallerToken:Authority:Foo`) and a
  key that is not an index inside `ClientClaimNames` or `ScopeClaimNames` now refuse
  startup instead of being dropped. The error names keys only, never their values.
- **`CredProx:CallerToken` reports every invalid value at once.** A missing `Authority`
  or `Audience`, a `RequireHttpsMetadata: false` with a non-loopback `Authority`, and an
  unusable `MaxTokenAge` are now listed together in one startup error, each with the same
  message as before. Before, startup stopped at the first one.
- **Startup errors for `CredProx:Scrubbing` and `CredProx:Errors` name their options type.**
  The message is unchanged; the exception's `OptionsType` is now `CredProxScrubbingOptions`
  or `CredProxErrorsOptions` instead of `object`.
- **New option `CredProx:Health:ProbeTimeout`** (default 10 seconds) bounds each health
  probe. See the fix below.
- **Throttle and health time spans have an upper bound.** `CredProx:Throttling:Interval`,
  `MaxQueueWait` and `MaxPause` (top level and per cluster), and
  `CredProx:Health:ProbeInterval`, are refused at startup above about 49.7 days
  (`uint.MaxValue - 1` milliseconds, the longest span a .NET timer accepts). Before, such a
  value was accepted and then made every throttled request, or the health loop, fail.

### Fixed

- **A held configuration no longer costs work on every secret read.** While the completeness
  hold was up, each secret read re-walked the configuration providers, probed their data and
  checked required files on disk. The held answer is now reused until the configuration
  reloads, a file provider completes a load or a new failure is recorded.

- **A misbehaving configuration file provider cannot break the completeness hold check.**
  Only "collection was modified" was tolerated from a provider's reads; any other exception
  from a custom provider escaped into rebinds and secret reads. Any non-fatal exception now
  counts as data present, so it neither throws nor invents a hold; likewise a host file
  provider that throws when asked whether a required file exists counts the file as present.

- **Overlapping rebinds can no longer commit older configuration over newer.** With a host
  secret source, credential, destination, connection and kill-switch registries rebind on
  two signals that fire on different threads; two binds could overlap and the slower, older
  one commit last. Rebinds are now serialized, as caller rebinds already were.

- **Configuration edits reach every registry with a custom secret source.** A host that
  registers its own `ISecretSource` (one that does not watch configuration) now sees
  destination, connection and credential edits land on a configuration reload, as caller and
  kill-switch edits already did. Hosts on the default configuration-backed source still
  rebind once per reload.
- **Azure `TokenCredential` tokens are cached for at most 24 hours.** A token whose
  `ExpiresOn` is more than a day out is cached until 24 hours from now, with one warning
  per credential. `AzureTokenCredentialProvider` gains constructors that take a
  `TimeProvider` and an optional logger.
- **Metering skips token usage on compressed responses and says so.** A metered response
  whose body still carries a `Content-Encoding` (gzip, br, zstd and so on) used to make the
  usage reader fail, and the request lost its token usage without a word. The usage reader
  is now skipped for such a body: the request and its bytes are still counted, the token
  counters stay untouched, and a warning names the route once per process.
- **Anthropic streams take output tokens only from `message_delta`.** The
  `output_tokens` on `message_start` is a placeholder (usually 1). A stream that was cut
  off, or whose usage arrived past `CredProx:Metering:MaxUsageParseBytes`, used to record
  that placeholder as its output count. Such a request now records its input tokens and
  leaves output unmetered, as the metrics documentation already said.
- **`MaxQueueWait` bounds the whole throttle wait.** A request that waited out a vendor
  pause then started a fresh `MaxQueueWait` in the limiter queue, so it could wait almost
  twice the bound. The limiter queue now gets only the time the pause left over.
- **A hanging health probe no longer freezes `/health`.** The health snapshot updated only
  after every probe answered, so one probe stuck on an unresponsive token endpoint kept
  `/health` at its last result indefinitely. Each probe now has `ProbeTimeout` to answer;
  past it the probe is reported Unhealthy ("the probe timed out after 10 s") and the other
  probes' results still land.
- **Unscrubbable `Content-Encoding` warnings are logged once per route.** The warning for a
  response whose encoding the scrubber cannot decode (zstd, for example) or whose encodings
  are chained was written on every response, flooding the log on a busy route, although
  the documentation said once. It now follows the other "cannot be inspected" warnings:
  one line per route and class per process.

### Security

- **The configuration completeness hold closes a timing gap.** When a watched configuration
  file failed to reload, its data was cleared a moment before the failure was recorded; a
  reload from another configuration source in that moment could rebind credentials,
  destinations, connections, callers or routes from the partial configuration. The hold now
  also engages when a watched file's data goes empty without a successful reload, so the
  previous configuration keeps serving.

- **A configuration file that fails during a rebind no longer leaves a partial registry.**
  The hold was checked only before a rebind or secret capture read the configuration; a
  watched file failing while it read produced a registry or secret snapshot missing that
  file's entries, kept until the file recovered. Every rebind and capture now checks again
  afterwards and discards a result that overlapped a load failure.

- **Deleting a required configuration file no longer rebinds from partial configuration.**
  .NET reloads a deleted `optional: false` file as empty, with no load error, so the
  deletion rebound every registry without that file's entries. The completeness hold now
  engages while a required file that reloads on change is missing and releases when it is
  back. A required file with `reloadOnChange: false` never reloads, so it keeps its data and
  its absence from disk does not hold. The hold releases only once the file's data is loaded
  again, not merely when the file is back on disk; if no reload arrives for a returned file,
  CredProx reloads that provider once itself. Deleting an optional file still applies as a
  normal change.

- **The completeness hold can no longer stick after a failed `ConfigurationManager` rebuild.**
  Editing a `ConfigurationManager`'s sources loads new providers before swapping them in;
  when one failed, the swap was aborted but its failure stayed recorded against a provider
  that never joined the configuration, holding every rebind until restart. Failures are now
  dropped once their provider is not part of the configuration. A failure the host ignored,
  which does not abort the rebuild, is kept until a configuration change has passed with its
  provider still absent, so the provider joining empty still holds.

- **`context.Ignore = true` no longer bypasses the completeness hold.** A host
  `OnLoadException` handler that set `Ignore` let the reload through over the cleared data,
  and CredProx rebound every registry from it. `Ignore` now only stops the exception: the
  failure is recorded and held, and the next clean load releases it. A handler the host
  assigns after CredProx started is chained onto again at the next configuration change.

- **Refused rebinds never log a foreign exception's message.** When a configuration reload
  is refused, every registry (credentials, destinations, connections, callers, kill switch)
  logs one line: the validation failures, or the message of a CredProx exception, which
  name keys and ids only, so the operator sees why; for any other exception (a host secret
  source, IO, the runtime) only its type, because its message can carry values. The
  exception object is never attached.

### Documentation

- **Configuration reference generated from the code.**
  [docs/reference/configuration.md](docs/reference/configuration.md) lists every `CredProx`
  section and key with its type, default, allowed values and description. It is generated
  from the options types and CI fails when it falls behind the code.
- **Error-code catalogue.** [docs/reference/errors.md](docs/reference/errors.md) lists every
  `credprox.*` problem code, its HTTP status and what to do about it. CI fails when a code in
  the source is missing from it.
- **Architecture page.** [docs/architecture.md](docs/architecture.md) walks the request path
  stage by stage and explains the token cache and the live-reload rules.
- **Files for AI tools.** `llms.txt` is a short map of the documentation, `llms-full.txt`
  carries the documentation in one file (CI checks it is current), and `AGENTS.md` tells a
  coding agent how the repository is laid out, built and tested.
- **A documentation index.** [docs/README.md](docs/README.md) lists the user documentation,
  starting from where a new user begins. Internal project records (plans, test reports,
  evaluations) moved to `docs/project`, out of the way of user pages.
- **Sample READMEs follow one layout**: what the sample shows, when to use it, how to run
  it, the expected output, its configuration and production notes.
- **README additions**: how CredProx works, when not to use it (including exactly how it
  changes responses), a first request against Microsoft Graph, and links to the new
  reference pages.
- **Secure hosting guide.** [docs/secure-hosting.md](docs/secure-hosting.md) covers running
  CredProx safely in production: network isolation and outbound restriction, TLS, host
  identity, protecting the health and metrics endpoints, secret rotation, log retention,
  rate limits and the kill switch, container hardening, patching and monitoring, with
  notes for Azure Container Apps, AKS and generic Kubernetes.

## [0.20.0] - 2026-12-30

### Changed

- **Basic client authentication form-encodes its halves.** The client id and the client
  secret are form-encoded before the colon and the base64, per RFC 6749 §2.3.1. A secret
  carrying `:`, `+` or `%` now reaches a strict token endpoint intact; before, those
  characters went through raw and the server could reject the pair. There is no option to
  keep the old encoding.
- **`DefaultLifetime` must be positive.** A zero or negative lifetime is refused where the
  credential is bound, instead of producing a token that is already expired.
- **Caller and cluster `Limits:Interval` are capped at 366 days.** An interval near
  `TimeSpan.MaxValue` used to be accepted and then overflowed the window arithmetic.
- **A repeated partition header gives no partition.** Two values for one partition header
  are refused rather than resolved by picking one.
- **HMAC signs the encoded outbound path.** The signature covers the path as it leaves the
  proxy, percent-escapes and all, instead of the decoded path.
- **The token cache keys on a bound-options fingerprint.** A configuration reload that
  changes the endpoint, client or scope lands on a different cache key, so the old token is
  never served under the new options.
- **Control characters in a fetched token are rejected.** A token carrying CR, LF or other
  control characters fails as malformed, like any other bad token response, instead of
  being cached as a value that breaks every header it lands in.
- **Clock skew moves `iat` back without lengthening `exp`.** A long skew no longer pushes a
  JWT assertion past the provider's own expiry cap.
- **A deleted login cookie no longer wins its slot.** A `Set-Cookie` with `Max-Age=0` is
  skipped when the login exchange looks for its cookie.
- **Credential requests are disposed after sending.** The deduplication pass releases each
  credential request once it has been sent, instead of holding it for the connection's life.

### Security

- **Roles keep their spaces.** The caller-token mapper splits only the scope claim on
  spaces, so a role named `Billing Admin` no longer grants the `Admin` operation.
- **The query credential drops case-variant copies and encodes `;`.** A caller key
  spelled in another case is stripped like its exact match, and a raw segment carrying
  a semicolon is encoded instead of passed through.
- **The token-cache fingerprint covers every token-deciding option**, length-prefixed so
  no value boundary can collide; literal secrets stay out of the digest.
- **The scrubber's escaped path redacts a secret right after a backslash.** A match that
  begins at the byte following an escape is caught, not skipped.
- **Malformed token responses are negatively cached again.** A rejected body occupies the
  negative-cache slot, so a failing endpoint is not retried on every request.

### Fixed

- **The query-placed credential rebuild keeps the raw query.** Caller segments travel in
  order, with duplicates and letter case kept; only the credential's own segments are
  dropped before the credential segment is appended.
- **A space-separated `scp` is split into scopes.** Delegated tokens whose scope is a
  space-separated list are accepted instead of refused as one unknown scope.
- **Metering works on retried attempts.** The usage peek is re-installed on the winning
  response of a retry, so a success on retry still carries its token counts.
- **A long vendor `Retry-After` passes through instead of being slept on.** A delay past
  the attempt timeout answers immediately rather than holding the throttle permit.
- **The direct JWKS is re-read on an unknown key id.** A rotated signing key no longer
  waits out the cache for a token exchange to succeed.
- **Refresh-on-401 replays the body and covers PUT and DELETE.** The replay buffer holds
  within `MaxRetriedBodyBytes`, and the refresh applies to every idempotent method, not
  only POST.
- **The scrubber recognises short JSON escapes and raw matches.** `\/`, `\"`, `\\` and the
  letter escapes decode in the echo view, and a secret ending in a backslash is caught even
  when the view decodes the following quote away.
- **A token-endpoint timeout maps to 502.** An escaped cancellation from token acquisition
  answers `credprox.credential_unavailable`, not a bare 400.
- **No double PathBase strip.** The operation allow-list matches the path as ASP.NET Core
  leaves it, relative to the base.
- **A BOM before a JSON error is handled.** A byte-order mark no longer keeps the vendor's
  JSON error detail a string instead of an object.
- **The throttle window jumps a long idle spell.** A short interval followed by a long idle
  period rolls the window in one step instead of one interval at a time.
- **CR-only event streams are framed per event.** A stream separated by lone CR pairs is
  scrubbed and metered event by event instead of stalling to the buffer.

### Performance

- **The 0.19.0 caller-budget allocation is removed.** Every caller-key route allocates
  40 B less per request than the 0.19.0 baseline.

### Added (Experimental)

- `TokenValidationException`, the rejection a malformed fetched token raises.
- `ITokenCache` fingerprint overloads, as default interface methods: a custom cache written
  against the older shape keeps working and simply ignores the fingerprint.
- `InMemoryTokenCache` fingerprint overloads.
- `CredProxProblemResponses.CreateResponse(int, string, string, TimeSpan)`.
- `ProxyRequestCloner.TryBufferForReplayAsync`, the shared replay buffer behind
  refresh-on-401.

## [0.19.0] - 2026-12-29

### Changed
- **Three new limits are on by default.** A caller holds at most
  `Limits:MaxHeldInbound` inbound windows at once (default the larger of 256 and the
  caller's per-window budget, so a generous budget that streams long responses is not
  refused by the floor); a cluster admits at
  most `CredProx:Throttling:MaxPauseWaiters` callers waiting out a vendor pause (default
  256); the instance measures at most `CredProx:MaxAggregateBodyBytes` request bytes in
  flight (default 256 MiB). Raise any of them to suit a deployment; set 0 to disable a
  bound. Each answers its overrun with the response its family already uses: 429
  `credprox.caller_throttled`, 429 `credprox.throttled`, 413.

### Security
- **Caller budgets now bound held inbound windows, not just the admission rate.** The
  windowed permits were released at admission, so a caller whose request bodies arrive
  slowly could hold unbounded inbound windows across window resets. A caller may now hold
  at most `Limits:MaxHeldInbound` windows at once (default the larger of 256 and its
  per-window budget; 0 disables); the overrun
  answers the existing `429 credprox.caller_throttled`.
- **The consent authorize URL is emitted as the validated, normalized absolute URI.** It
  was validated on the parsed Uri but emitted as the provider's raw string, so a spelling
  the parser normalizes (control characters, surrounding whitespace, scheme case) reached
  the browser in a form the validator never saw.
- **Vendor-pause waiters are counted.** Callers waiting out a cluster pause wait before
  the dispatch queue exists, so `QueueLimit` never bounded them; `CredProx:Throttling:
  MaxPauseWaiters` (default 256; 0 disables) now bounds them, and the overrun answers the
  existing `429 credprox.throttled`.
- **Case-variant query caller keys are stripped before forwarding.** A caller key sent
  as a query parameter in a different letter case was authenticated but not stripped, so
  the caller's own key reached the vendor; the strip and the reader now share one
  case-insensitive name match, and the presented key value is registered for scrubbing so
  vendor echoes are redacted.
- **Measured request bodies have an instance-wide aggregate cap.** The per-stream
  `MaxBodyBytes` bound one body; N concurrent measured bodies each just under the cap were
  all held at once. `CredProx:MaxAggregateBodyBytes` (default 256 MiB; 0 disables) bounds
  the measured bytes in flight, and the overrun answers the existing `413`.

## [0.18.1] - 2026-12-28

### Dependencies
- **Microsoft.IdentityModel.\* 8.12.0 to 8.26.0** (Protocols.OpenIdConnect and
  JsonWebTokens, same version). The hold at 8.12.0 ended because 8.26.0 declares
  Microsoft.Bcl.Cryptography 10.0.16, clear of the advisory that 10.0.2 carried;
  the resolved graph proves Bcl.Cryptography at 10.0.16 or later on both
  frameworks and the vulnerable scan is clean.
- **Microsoft.Extensions.Http.Resilience to its current patch per framework:**
  10.11.1 on net10.0 (the 10.x line continues past 10.0.0) and 11.1.0 on net11.0.
  The net10.0 graph gains no 11.x packages.
- **Microsoft.AspNetCore.Authentication.JwtBearer split per framework:** 10.0.16
  on net10.0 and 11.0.1 on net11.0 (the .NET 11 support change left one 10.0.0 pin for both).
- **Azure.Core 1.65.0 to 1.65.1.** Azure.Identity stays at 1.21.0; it needs no
  move for this patch.
- **Microsoft.Bcl.Cryptography pinned at 10.0.16 and referenced explicitly by
  the three sample StubApi projects.** JwtBearer 10.0.16 pulls
  Microsoft.IdentityModel.Tokens 8.19.2, which declares the vulnerable
  10.0.2; the sample graphs carry no CredProx, so nothing there lifts it.

No public API change; no retarget; nothing required on upgrade.

## [0.18.0] - 2026-12-24

### Added
- **net11.0 target on all six packages.** Nothing is dropped: .NET 10 stays
  supported (LTS to 2028-11) and keeps its own build of every package. The
  Microsoft.Extensions dependencies are framework-matched - the 10.0.x line for
  net10.0, the 11.0.x line for net11.0 - and every other dependency stays
  single-versioned. The unit, security and conformance suites run on both
  frameworks, locally and in CI, which installs both SDK lines. No public API
  change.

### Changed
- **Package author and copyright holder are now GravLabs.** The NuGet author, company
  and copyright metadata of all six packages, and the LICENSE copyright line, name
  GravLabs. Packages already published keep their original metadata.

### Dependencies
- **Microsoft.Extensions off the 9.0.0 line** (out of support since 2026-11-10): Http,
  Hosting.Abstractions, Diagnostics.HealthChecks and Configuration.FileExtensions move to
  10.0.16; Http.Resilience to 10.0.0, its current 10.x - the one that matters most of the
  five, because it is not in the shared framework and users really get it.
- **Azure.Core 1.65.0 with Azure.Identity 1.21.0, moved together.** The older pin predated
  the credential merge in Azure.Core; with both on the current line the collision the pin
  comment recorded does not occur (zero CS0433 across the full solution, samples included).
  Consumers of CredProx.Azure now also resolve Microsoft.Identity.Client and
  System.ClientModel transitively - part of what the merged Azure.Core declares.
- **In-major test and sample tools:** FsCheck.Xunit 3.6.0, Testcontainers(.Keycloak)
  4.17.0, OpenTelemetry* 1.21.0. No public API change; no retarget; the SDK pin in
  global.json is untouched.

## [0.17.0] - 2026-12-03

### Added
- **Three vendor examples with offline witnesses** (`samples/`): `PowerBI` (service
  principal and the exchange-to-resource flow), `SaaSConnector` (a third-party credential
  plugged in through the extension surface, against a local SaaS vendor stand-in) and
  `WorkloadIdentityFederation` (the same host outside Azure — GitHub Actions or an AKS
  pod — exchanging the platform's own identity and holding no secret). Every smoke cell
  runs against local stand-ins; the live legs stay documented, not required.
- **Caller key from one named query parameter** (`CredProx`): a caller may present its API
  key in a URL query parameter when `CredProx:Callers:{id}:QueryParameterName` names it;
  absent, the caller takes the key from the configured header exactly as before. The
  header wins wherever both are present; a duplicated parameter name is refused, never
  guessed at; the parameter is removed from the outbound URL before forwarding — every
  request-side spelling of the configured name is dropped (the strip decodes segment
  names the way the request parser does: a literal `+` is a space, percent escapes are
  decoded) — and the configured name is validated at startup to URL-unreserved
  characters (`A-Za-z0-9-._~`), so a configured name never needs an encoding. The key's
  value never appears in CredProx's own log lines or the problem body — the URL itself
  reaches whatever request logging the host runs, which is the weaker property this
  option carries. A URL-borne key is weaker than
  a header — URLs reach proxy and server logs — so it is a per-caller opt-in, off by
  default. `CallerDefinition.QueryParameterName` is new and additive.

## [0.16.0] - 2026-12-01

### Added
- **Reported-token ceiling** (`CredProx.Operations`): `CredProx:Metering:MaxReportedTokensPerField`
  (default 100000000). A single reported token field above it on an opted-in route is refused —
  the field stays exactly as if that report had never arrived, never clamped into a billable
  number — and each refusal is counted in a new `credprox.usage.rejected_reports` counter
  (tag `credprox.reason`) with one warning line per route per process. `IUsageReader` gained a
  `RejectedReportedFields` count for hosts that carry their own reader. (security pass F-1)
- **Startup admission visibility** (`CredProx`): the gateway logs one Information line at
  startup naming which caller admission mechanisms are live — caller-key machinery, the
  caller-token scheme, third-party authenticator types, names only, never configuration
  values — so a half-installed admission story is visible at startup instead of silently
  equivalent to an absent section. (security pass F-4)
- **Circuit-breaker transitions are operator-visible** (`CredProx.Operations`): the breaker
  now logs a Warning when it opens (naming the cluster and the break duration), Information
  lines when it half-opens and when it closes (naming how long the circuit was actually
  broken), and `credprox.resilience.circuit_half_opened` / `circuit_closed` counters join
  `circuit_opened`, all tagged `credprox.cluster`. Hosts that add JSON config files also get
  an operator line when a save fails to parse — the library observes load failures itself
  and holds the last-good state, `docs/production.md` §10 — instead of swallowing
  the signal. (slice 4b drills)
- **The completeness hold: an incomplete configuration can no longer gut a registry**
  (`CredProx`): while a watched JSON config file failed to load, the *next unrelated*
  reload — a Key Vault poll tick, any other provider — fired the configuration token and
  CredProx rebound against the partial configuration: every credential defined in the broken
  file was silently replaced away, and its `secret:` references resolved to null (one bad
  save plus one poll tick took down that file's minting — the d6 re-drill's shape). CredProx
  now detects incomplete configuration itself and holds its last good state until it is
  complete again (`ConfigurationCompleteness`): each file source's `OnLoadException` gets a
  chained observer (a host-set handler is kept and called; `Ignore` is never set; chained
  roots are walked and files added after registration are picked up at the next change), a
  failed load logs one Error naming the file and error type, and while the file is broken
  every registry rebind is skipped and the `secret:` snapshot is frozen — the previous
  registries AND the secrets they resolve keep serving — announced once at Warning. A file
  is complete again only when its own reload token has fired (a successful load), checked
  lazily so change-callback order proves nothing; the last recovery logs one Information
  line and rebinds and recapture resume. A non-root configuration logs one Information line
  at startup that the hold is inactive there; non-file providers are out of scope because
  their failures keep their data (Key Vault serves last-polled values through a failed
  poll). New core dependency: `Microsoft.Extensions.Configuration.FileExtensions` (9.0.0),
  justified by correctness — every host using `AddJsonFile` already carries it.
  (slice 4b, ADR-0010; tests: `ConfigurationCompletenessHoldTests`)
- **The completeness hold now covers the YARP route table** (`CredProx`): in the documented
  shape (`LoadFromConfig(...).AddCredProx()`), one bad save plus one unrelated reload cleared
  the file's data and YARP rebuilt its route table from it — every route that file carried
  dropped, and requests died at endpoint routing before any authentication, with nothing
  logged (the d6 re-drill: 8020/14229 caller failures while CredProx's own hold worked).
  `AddCredProx(IReverseProxyBuilder)` now wraps the proxy configuration providers registered up
  to that call in the completeness hold: while a watched file stays broken YARP keeps serving
  the last complete route table, and recovery fires exactly one reload, so route edits made in
  the fix land with it. An initial load is never held; with no file-backed secret source every
  call is plain pass-through. Two Information lines mark each episode — hold inception naming
  the held route count, and release on recovery; they announce at inception rather than on
  read because the d6 re-run proved nothing pulls mid-hold. A provider registered after
  `AddCredProx` is named at startup as not protected. Other consumers
  of the same file (the host's own `IOptionsMonitor` bindings, other libraries) are not
  protected — keep settings that must survive a broken file out of it.
  (slice 4b, ADR-0010; tests: `YarpRouteTableCompletenessHoldTests`)
- **Bounded token-cache key tracking** (`CredProx`): `TokenCacheOptions.MaxTrackedKeys`
  (default 10 000, `0` disables the sweep) bounds how many `(credential, partition)`
  entries the in-memory token cache tracks. Once the table passes it, entries holding
  nothing servable — a token past its refresh point, a negative entry past its TTL, a key
  cleared by `Invalidate` with no fetch in flight — are swept on the next fetch; live
  tokens, remembered failures and in-flight fetches are never dropped, so what the cache
  serves is unchanged and `Invalidate`'s semantics stay untouched. Before this the table
  only ever grew, one entry per key ever seen, and the partition dimension is one callers
  influence. (slice 7 audit)

### Fixed
- **A slow vendor can finally open the circuit** (`CredProx.Operations`): the per-attempt
  timeout sat outside the circuit breaker, so a timed-out attempt reached the breaker as a
  cancellation indistinguishable from a caller walk-away and the timeout rejection was never
  counted — under a sustained slow cluster the circuit never opened and every caller waited
  the full attempt timeout for as long as the fault lasted. The timeout now runs inside the
  breaker: attempt timeouts count as failures and open the circuit as the options already
  promised, the retry never hammers an open circuit, and caller cancellation is still never
  counted and never retried. (slice 4b drill d1)
- **A failed config reload no longer starves minting** (`CredProx`): `ConfigurationSecretSource`
  read `IConfiguration` live on every lookup, so a watched config file that failed to parse -
  which clears that provider's data and fires no change signal at all - left every `secret:`
  reference defined in that file resolving null. The credential registry was kept, but minting
  died at the next token-cache miss: a live drill took caller failures from zero to about 4/s
  within 30 s while authentication and the snapshot-sourced credential classes stayed clean.
  Secret values now resolve from a snapshot the secret source keeps current itself - captured
  paired with the configuration's reload token and refreshed on reads that find the token
  fired, so callback order never decides what a lookup resolves. A load that fails fires
  nothing and advances nothing: on a failed load, the previous registry AND its secrets are
  kept (a kept registry is never starved of the `secret:` values it resolves, minting
  included), while rotation and deliberate removal through a good reload take effect at that
  reload. (slice 4b drill d6)
- **Non-streaming usage parsing is single-pass** (`CredProx.Operations`): every arriving chunk
  re-walked the whole held prefix of the response body, so parse cost tracked chunk count
  rather than body size (about 70x the time for 16x the bytes at the 16 MiB window). The two
  JSON usage readers now resume one walk across chunks; metered values are unchanged.
  (security pass F-2)
- **Usage-reader failures are visible** (`CredProx.Operations`): a throwing reader still
  forwarded the caller's bytes untouched and cost the response only its token metering, but
  the catch was silent — "the provider reported nothing" was indistinguishable from "metering
  broke on this route". There is now a `credprox.usage.read_failures` counter (tag
  `credprox.reason`: `feed`, `complete`) and one warning line per route per process.
  (security pass F-3)
- **Non-number token counts in streaming usage events** (`CredProx.Operations`): a `usage`
  object carrying a string, null, boolean, object or array in a token field threw
  `InvalidOperationException` past the SSE readers' JSON-only catch — a fuzzing leg crashed
  23 times on it and the shipped pipeline would silently lose the response's whole token
  count. A non-number value is now simply not a report: the readers meter JSON numbers only,
  mirroring the JSON walker's decline-is-not-failure stance. (security pass F-8)
- **Childless operations sections now refuse startup** (`CredProx.Operations`): an operations
  section written as a single value, as a null entry, or as an empty object registers
  nothing — the options binder reads only child keys — yet startup accepted it and the leg
  went silent at runtime. Startup now refuses such a section, names the path, and gives both
  fixes: write the leg's options as settings under it, or remove the key to leave that leg
  off. Only a truly absent key still leaves a leg off. (slice 7 audit)
- **The replaced-secret-source startup disclosure tells the truth** (`CredProx`): when the
  host replaces the secret source with one not backed by configuration, no completeness
  tracker exists on that host at all, so the completeness hold is fully inactive — the old
  line admitted only part of this. The disclosure now also names the coupling that follows:
  the credential, destination and connection registries rebind only when that source's own
  change token fires, because that is the only reload trigger they watch; the caller and
  kill-switch registries additionally follow configuration reloads. (slice 7 audit)
- **The SSE event scrubber stopped moving the whole pending remainder per event**
  (`CredProx`): scrubbing an event stream built from many small events — a vendor's SSE
  burst — re-shifted everything still pending on every consumed event, so a burst of
  small events cost quadratic copying on the response path. The scrubber now advances a
  cursor over its pending buffer and compacts it only when the tail space actually blocks
  the next append, at most one physical copy per fill. Scrubbed output is byte-identical,
  verified across buffer fills. (slice 7 audit)
- **The SSE usage readers stopped copying the whole frame per event**
  (`CredProx.Operations`): same cursor shape as the scrubber — a burst of vendor stream
  events no longer pays a full frame move per consumed event, and metered values and
  forwarded bytes are unchanged. (slice 7 audit)

### Security
- **Response trailers are scrubbed like response headers** (`CredProx`): a vendor that
  echoes the caller's credential back in an HTTP trailer reached an HTTP/2 caller verbatim —
  the scrubber covered response headers and the body, and the forwarder copies trailers
  through. `TrailingHeaders` are now scrubbed with the same matcher before the caller sees
  them. (HTTP/1.1 callers cannot receive trailers at all on this host, which is why the gap
  only crossed on HTTP/2.) Header and trailer names are not scrubbed, only values: a secret
  a vendor puts in a header or trailer name is forwarded untouched. (slice 7 audit)
- **The exchanged-token cache key is length-prefixed** (`CredProx`): the composite cache key
  for exchanged tokens now prefixes each part with its length
  (`p:<len>:<partition>|u:<len>:<subject>`), so a partition or subject that itself contains
  the part marker can no longer re-split into another user's cache entry. (slice 7 audit)
- **Carried caller claims no longer reach the verified identity** (`CredProx`): a request
  whose own token already carried CredProx's caller claim types published them onward as
  part of the verified identity. The gateway now strips carried CredProx caller claims
  before publishing, so only claims CredProx itself minted survive. (slice 7 audit)
- **Accepted token client ids are frozen into the registry generation** (`CredProx`): the
  client-id listing the caller mapper matches against is now the one carried by the registry
  generation the validators accepted. A rebind the validators refused can no longer
  retarget which client ids belong to which caller through live configuration.
  (slice 7 audit)
- **A cluster client is never built without its referenced certificate** (`CredProx`): when
  a cluster references a connection the live registry does not hold — a refused or missing
  bind — the client build is now refused with a named error instead of silently building
  without its client certificate, which would have served an mTLS destination anonymously.
  Other clusters are unaffected by such a reload: each keeps serving on its previous
  certificate until a reload lands. (slice 7 audit)
- **A matrix parameter no longer disguises a path traversal** (`CredProx`): the path safety
  gate now strips `;parameter` from a segment before judging it, so `/v1/..;x/admin` is
  refused exactly like `/v1/../admin` — an upstream that strips matrix parameters before
  normalizing resolved the disguised form as traversal. A literal like `a..;x` stays legal.
  (slice 7 audit)

- **The kill switch follows configuration reloads even with a replaced secret source**
  (`CredProx`): a host that replaces the secret source with one not backed by
  configuration gets a kill switch that rebinds only when that source's own change token
  fires — so a rotation of `CredProx:KillSwitch` delivered by a configuration reload never
  reached it, and a credential the operator had disabled kept serving until the replaced
  source happened to fire. The kill-switch registry now also watches the configuration
  reload token (a source already backed by that configuration still counts as one watch,
  so a plain host rebinds no more often than before), and the completeness hold keeps an
  incomplete configuration from driving the rebind. The credential, destination and
  connection registries deliberately keep the single-watch behaviour for this release.
  (slice 7 audit)

### Changed
- **`DefaultCallerTokenMapper`'s three-argument constructor stays as an obsolete overload**
  (`CredProx.Identity`): the constructor removed on this branch is restored so 0.15.x hosts
  keep compiling. It ignores its `IConfiguration` argument and delegates to the
  two-argument constructor — the accepted client-id listing comes from the registry
  generation the validators bound, never from live configuration — and is marked
  `[Obsolete]` pointing at the two-argument form. (slice 7 audit)
- **`samples/AgentTokens` secret hygiene**: the shipped config no longer carries a
  live-shaped literal in the secret slot (the slot carries no value at all — an empty secret
  starts silently, an unresolvable reference refuses startup, and the real value comes from
  the environment or a vault source), the README walkthrough no longer passes the client
  secret or the minted token on a command line (both are read from a prompt or a file and
  unset afterwards), and the six minted file names are gitignored so a skipped cleanup can
  never commit key material. Re-running the README literally caught a live doc bug: the mint
  wrote the token file without a trailing newline, so the documented `read && export` line
  short-circuited on the EOF return — the mint now ends with a newline. (security pass F-5)

### Documentation
- **Inbound width and slow clients are documented as host controls**
  (`docs/production.md`): the audit settled three leads — the concurrent in-flight window
  behind the caller budget, the waiters of a vendor 429 cluster pause, and a slow client
  dribbling a body an HMAC route must hash — as deployment facts rather than library
  defects, and the production guide now states what CredProx bounds per request
  (rented-buffer streaming, the 1 MiB HMAC `BufferBody` ceiling and its refusal,
  per-cluster rate and concurrency limits) against the host knobs that supply the rest:
  Kestrel `MinDataRate` to end a dribble, `MaxConcurrentConnections` and HTTP/2
  `MaxStreams` to cap the width, `MaxRequestBodySize` to cap size. (slice 7 audit)

### Known issues

- **One-time token re-mint after upgrading (persistent token caches):** the exchanged-token
  cache key format changed (length-prefixed parts). A host whose `ITokenCache` persists
  across the upgrade sees every delegated token re-minted once, after which caching resumes
  normally on the new keys. (slice 7 audit)
- **Packaged XML docs carry an internal reference id (found post-publish):** the
  published `0.14.0` and `0.15.0` packages carry an internal reference id in
  their packaged XML docs, copied from comments on internal types. It reveals no
  secret and has no functional or security impact; the published packages are
  immutable, and the pack-time sanity loop and the CI symbol checks now both
  scan packaged XML docs so no future release ships with one (see PUBLISHING.md).

## [0.15.2] - 2026-11-25

### Added
- **Usage metering** (`CredProx.Operations`, ADR-0008): a `CredProx:Metering` section arms
  the leg through `.AddOperations()` and emits on the existing `CredProx` meter — a
  `credprox.requests` counter and `credprox.request.bytes`/`credprox.response.bytes`
  histograms tagged by caller, credential, destination, route and status class (never a
  key, token or any per-traffic value; cardinality is bounded by configuration). Routes
  that opt in with `CredProx.Metering.Usage: "<format>"` route metadata also get
  `credprox.usage.input_tokens`/`credprox.usage.output_tokens` counters read from the
  provider's own usage report (built-in formats `anthropic` and `openai`, each covering
  its non-streaming and streaming reports); a response that reports no usage is counted
  unmetered for tokens, never guessed, and reading usage never buffers or alters what the
  caller receives. An unregistered leg creates no instruments and runs no pipeline code. See
  `docs/operations/metrics.md`; the AiGateway sample exports the meters (OTLP by default,
  console by `Metrics:Console`). Experimental (`CREDPROX001`): `CredProxMetering`,
  `CredProxMeteringOptions`, `IUsageReader`.
- **Per-route usage formats** (`CredProx.Operations`, M54, ADR-0009): `IUsageReader` gained
  a `Format` member and the `CredProx.Metering.Usage` route value now NAMES the usage
  format (`"anthropic"`, `"openai"`, or a host reader's own format) instead of the `"true"`
  preview spelling. Selection takes the reader whose `Format` matches the route (ordinal,
  case-insensitive) whose `CanRead` claims the media type, so vendors sharing a media type
  never compete and a host reader with its own format wins its route outright. Built in:
  `openai` JSON (`prompt_tokens`/`completion_tokens`; detail objects such as
  `completion_tokens_details.reasoning_tokens` are already included upstream and never
  added again) and `openai` streaming — exactly the usage-only event (empty `choices` plus
  `usage`); a stream that never carries it (`stream_options.include_usage` unset) stays
  unmetered for tokens. A route naming a format no registered reader declares is refused at
  startup and on every configuration reload, naming the route id and the value — the
  metering leg contributes its own route validator; zero core changes.
- **Scope as an assertion claim** (`CredProx.Identity`, M55): `JwtAssertion` gained
  `ScopeInAssertion` — on, it mints the configured `Scope` as the `scope` claim inside
  the signed assertion and the token request carries no scope form parameter (one
  supplier: Google requires `scope` in the claim set and its token POST carries only
  `grant_type` and `assertion`; other vendors want the form parameter, which stays the
  unchanged default). Startup refuses the option on with no `Scope`.
  `docs/vendors/google.md` is now a working recipe for service accounts.
- New example `samples/FoundryLocalGateway`: CredProx as the only gate on a local
  model — the model id comes from configuration and every caller reaches the model
  through a registered credential, with an offline proof of the gate.
- New example `samples/FoundryLocalCloud`: local and cloud model routes behind one
  front, chosen by configuration, each route carrying its own credential.
- New example `samples/FoundryLocalAgent`: the tool-calling agent pattern on a local
  model — the agent holds its own Entra caller token (not a caller key) and the model
  id comes from configuration.
- New example `samples/AzureOpenAI`: callers reach an Azure OpenAI deployment through
  CredProx with an Entra-only credential; ships with an offline stand-in, and the live
  leg is create-and-destroy.
- `samples/AgentTokens` is now a real tool-calling agent: a Messages-API client holding
  only its own Entra bearer, the model route carrying CredProx's own `x-api-key`
  credential with the usage-metering leg armed; the shipped config gained the
  `CredProx:Metering` section (`.AddOperations()` arms only when it exists) and the
  README's setup steps assign both app roles, so step 2 no longer leads into a 403.
- Five new vendor guides (`docs/vendors/`), listed in both docs indexes: **OpenAI**
  (StaticKey bearer with the caller's own key stripped), **Slack** (bot token as a
  StaticKey bearer on slack.com hosts), **Stripe** (key-as-bearer StaticKey with the
  Basic-encoding route), **Atlassian Jira and Confluence** (the Basic header expressed
  with the existing built-in types) and **Google** (the `ScopeInAssertion` service-account
  recipe). Every gotcha is cited to public vendor docs.

## [0.15.1] - 2026-11-22

### Fixed
- GitHub App and other token exchanges now send `User-Agent: CredProx/<version>`; GitHub
  refused the installation-token exchange with 403 before (affected 0.15.0 and earlier).
  The caller-token metadata/JWKS client sends the same header.

### Documentation
- The AzureContainerApps sample README requires AZURE_CLIENT_ID for a user-assigned
  identity; the AgentTokens sample asks Entra for v2 tokens, with the API client id as
  audience.

## [0.15.0] - 2026-11-21

### Added
- **One entry point hands back a builder** (ADR-0007):
  `builder.Services.AddCredProx(builder.Configuration)` now registers the core defaults
  and returns a `CredProxBuilder` you chain add-on calls onto: `.AddIdentity()`
  (`CredProx.Identity`), `.AddOperations()` (`CredProx.Operations`) and
  `.AddAzure(credential)` (`CredProx.Azure`). Extension seams also ride the builder:
  `WithCredentialType<TProvider, TOptions>(typeName)`, `WithCallerAuthenticator<T>()`,
  `WithCallerRegistryValidator<T>()` and `WithCallerRegistryContributor<T>()`.
### Breaking (setup surface)
0.15 groups the packages by dependency and collapses the registration surface to the
entry plus one chained call per add-on package (ADR-0007). Code written for 0.14 must
change wherever it names one of the calls below; config keys and credential `Type`
values are unchanged.
- **Packages:** `CredProx.OAuth` and `CredProx.CallerTokens` merge into
  `CredProx.Identity`; `CredProx.AzureKeyVault` renames to `CredProx.Azure` (it always
  held only the `TokenCredential` type — Key Vault stays the Azure SDK's own
  configuration provider); `CredProx.CallerKeys`, `CredProx.Hmac` and
  `CredProx.LoginExchange` merge into the core. Six ids ship: `CredProx`,
  `CredProx.Abstractions`, `CredProx.Azure`, `CredProx.Identity`, `CredProx.Operations`,
  `CredProx.Testing`. CredProx.CallerKeys, CredProx.Hmac and CredProx.LoginExchange
  (now in CredProx), CredProx.OAuth and CredProx.CallerTokens (now CredProx.Identity)
  and CredProx.AzureKeyVault (now CredProx.Azure) have been removed from the package
  registry; reference the replacement package instead.
- **The reverse-proxy hookup takes no arguments:**
  `AddReverseProxy().…AddCredProx(builder.Configuration)` becomes `.AddCredProx()`. The
  core entry owns the pipeline wiring; a no-arg call without a prior
  `services.AddCredProx(configuration)` fails at startup naming it.
- **Nineteen registration extensions are internal now** — the public surface is the
  entry, the chained add-on calls, the `With*` seams and the no-arg reverse-proxy call.
  Per name: `AddCredProxTokenCache`, `AddCredProxConfigurationSecrets`,
  `AddCredProxBuiltInCredentials`, `AddCredProxCredentials`, `AddCredProxCallerPolicy`
  and `AddCredProxAudit` → the entry arms all of them (`AddCredProxAudit` only when a
  `CredProx:Audit` section is present). `AddCredProxHmac` and `AddCredProxLoginExchange`
  → the entry's built-in credential set. `AddCredProxCallerAuthentication` → the entry
  arms the caller-key machinery when any caller declares key hashes.
  `AddCredProxCredentialType<TProvider, TOptions>` → `WithCredentialType<TProvider, TOptions>(typeName)`.
  `AddCredProxCallerAuthenticator<T>` → `WithCallerAuthenticator<T>()`;
  `AddCredProxCallerRegistryValidator<T>` → `WithCallerRegistryValidator<T>()`;
  `AddCredProxCallerRegistryContributor<T>` → `WithCallerRegistryContributor<T>()`.
  `AddCredProxOAuth` and `AddCredProxCallerTokenAuthentication` → `.AddIdentity()`
  (the caller-token leg arms only when a `CredProx:CallerToken` section is present).
  `AddCredProxThrottling`, `AddCredProxResilience`, `AddCredProxHealthProbes` →
  `.AddOperations()` (each leg arms only when its own section is present).
  `AddCredProxAzureTokenCredential` → `.AddAzure(credential)`.
- **`ICallerStore` and `CallerKeyMatch` changed namespace back:** `CredProx.CallerKeys.*`
  to `CredProx.Abstractions.*` — the caller store is a public contract and contracts
  ship in Abstractions. Same types, same members; add `using CredProx.Abstractions;`
  wherever you implement or name them.
### Changed behaviour
- **`CredProx:Throttling` absent now means no throttle leg.** Calling
  `AddCredProxThrottling` with no section still paused the cluster on a vendor 429 and
  queued or refused later requests (the pause default is on even with zero permits).
  From 0.15 `.AddOperations()` arms the limiter only when the section exists — write
  `CredProx:Throttling` (any keys, or just an empty section) to keep the pause.
- **`CredProx:Resilience` absent now means no retry and no circuit breaker.** Calling
  `AddCredProxResilience` with no section ran retries (3), a 30 s attempt timeout and a
  per-cluster breaker with the shipped defaults on every cluster; from 0.15 the
  resilience leg rides its own section.
- **`CredProx:Health` absent now means no probe loop and no `credprox` check.** Calling
  `AddCredProxHealthProbes` with no section still probed token obtainability and
  certificate expiry on a 5-minute loop; from 0.15 the health leg rides its own
  section.
- **A configured `CredProx:Audit` section now arms the audit log by itself.** A host
  that carried the section but never called `AddCredProxAudit` had an inert
  configuration; from 0.15 the entry turns the audit log on for it — records start
  arriving at the `CredProx.Audit` logger category. Turn it off with
  `CredProx:Audit:Enabled=false`.
- **Caller keys arm themselves when any caller declares key hashes.** A host with a
  plugin `ICallerAuthenticator` and stray `CredProx:Callers:<id>:Keys` entries
  previously authenticated through the plugin alone; the key entries now also arm the
  caller-key scheme beside it. Remove the `Keys` entries (or keep them — the two
  schemes coexist by design).

## [0.14.0] - 2026-11-20

### Changed behaviour

- HMAC signing now refuses to sign a request whose signed components are ambiguous
  under the configured separator: when a header, path or query value carries the
  configured separator — or a multi-value header value carries the `,` that joins its
  values — the canonical string could stand for two distinct requests, so CredProx
  answers with a 422 `credprox.canonical_ambiguous` problem response instead of
  forwarding a signature the vendor cannot pin to one request. Configurations that
  chose a separator legal inside header values (`|`, `&`, `:`, `,`, space) and serve
  traffic that carries it now get these refusals; the newline default is not
  constructible through validated header values. Requests whose values carry no
  separator sign exactly as before.
- Header hygiene now removes the caller's own `Authorization` and `Cookie` headers
  before forwarding, on every route (M45 security finding F-4): a caller's credential
  no longer rides to a third-party vendor on routes whose own credential is placed
  elsewhere. The credential CredProx attaches is placed after the strip — a
  header-placed vendor credential is unaffected — and the caller's other headers flow
  unchanged. To keep today's behaviour on a route, set route metadata
  `CredProx.CallerHeaderStrip = "off"` (case-insensitive; any other value, including a
  misspelling, strips like every other route).
- A host-defined `CredProxAuth.CallerPolicy` is no longer replaced when it is registered
  before `AddCredProxCallerAuthentication` or `AddCredProxCallerPolicy`: CredProx skips its
  own policy registration once the name carries a policy, and a host definition added later
  still takes effect, so the host definition wins in either registration order (ADR-0006
  host-first).
- **Refresh-on-401 replays larger request bodies.** The retried-body cap rose from 64 KiB to
  1 MiB, so a request with a body between 64 KiB and 1 MiB that answers 401 is now replayed
  with the refreshed credential (the other retry rules, buffering included, are unchanged).
  To keep the old cap: `services.Configure<RefreshOn401Options>(o => o.MaxRetriedBodyBytes = 65536);`

### Breaking (experimental API)

The 0.14.0 surface freeze for 1.0 changes only `[Experimental]` APIs. Code and configuration
written for 0.13.1 keep compiling and starting unless they name one of the things below; the
behaviour changes are listed under Changed behaviour.

- **`ICallerStore` and `CallerKeyMatch` changed namespace:** `CredProx.Abstractions.*` to
  `CredProx.CallerKeys.*`, so the declaration namespace matches the `CredProx.CallerKeys`
  package that ships them. Same types, same members, same registrations. Add
  `using CredProx.CallerKeys;` (or spell the full name) wherever you implement or name the
  caller store; code that only passes these types around — the `CallerKeyAuthenticationHandler`
  constructor and `ConfigCallerStore.ResolveKeyAsync` take or return them — is covered by the
  same one-line fix.

- **`TokenExchangeOptions.Audience` is now `InboundAudience`.** Same meaning: the audience the
  caller's inbound token must carry (the outbound audience you send when requesting a token has
  always been `RequestedAudience` — the old name just did not say which side it read). Rename
  the config key too: `CredProx:Credentials:<name>:Audience` becomes
  `CredProx:Credentials:<name>:InboundAudience`. The old key is not read and now refuses
  startup by name.

- **`LoginExchangeOptions.Lifetime` is now `DefaultLifetime`.** Same meaning: the token lifetime
  assumed when the login response carries no expiry (default one hour). Rename
  `CredProx:Credentials:<name>:Lifetime` to `...:DefaultLifetime`; the old key refuses startup
  by name.

- **Seven public types no longer have public constructors:** `CallerRegistryProvider`,
  `ConnectionRegistryProvider`, `CredentialRegistryProvider`, `DestinationResolutionFeature`,
  `CredProxStartupValidator`, `CredProxConfigValidator` and `CredProxTransformProvider`
  (`CallerRegistryProvider` has both of its constructors changed). The types stay public and
  the registrations are unchanged — if you constructed one of these directly, resolve the
  registered instance from your service provider instead.

- **Thirteen types are now internal:** `CallerBinder`, `ConnectionBinder`, `DestinationBinder`,
  `CredentialBinder`, `CredentialTypeRegistration`, `DestinationRegistryProvider`,
  `DestinationRegistry`, `DestinationEntry`, `TokenRefreshHandler`, `TokenRefreshTargets`,
  `ConfigurationSecretSource`, `SecretReferenceValidator` and `CredProxPipeline`. Working
  configs need no change: the registries are still bound from `CredProx:*` configuration,
  credential types still register through `AddCredProxCredentialType`, the configuration
  secret source still arrives with `AddCredProxConfigurationSecrets`, and startup still
  validates every section. Code that named one of these types — resolving a registry directly,
  for instance — no longer compiles; open an issue describing what you needed it for.

- **`CredProxRequestState.Destination` is now internal**, together with the `DestinationEntry`
  type it returned: code in a feature that read the resolved destination of a request no
  longer compiles. There is no public replacement yet — open an issue describing what you
  needed it for.

### Security

- New opt-in `CredProx:Scrubbing:FailClosed` (default `false`): when on, an upstream
  response the scrubber cannot inspect — non-text or missing media type, unknown or
  chained `Content-Encoding`, or a body in a charset the byte matcher cannot read
  (the `utf-16`/`utf-32` family, a stateful name like `iso-2022-jp`, or an unknown
  declared name — the readable ASCII-compatible charsets `utf-8`/`utf8`, `us-ascii`/`ascii`,
  `iso-8859-1` through `iso-8859-11` and `iso-8859-13` through `iso-8859-16` (there is no
  iso-8859-12), and `windows-1250` through `windows-1258`, matched by exact published name,
  are inspected normally and never refused) — is refused with
  a `credprox.response_uninspectable` problem response instead of forwarded
  byte-identical, error responses included. A host that does not turn it on keeps
  today's behaviour exactly: those bodies are forwarded as they are today (including
  ASCII-compatible declared charsets like `iso-8859-1`, which stay scrubbable on
  purpose) and each class logs its one warning per route. Alias spellings such as latin1,
  l1, iso8859-1 and cp1252 are not on the readable list. With the fail-closed option they
  are refused; in the default mode their bytes are searched as-is, which finds a plain
  ASCII echo but is not guaranteed. Declare the canonical name. The gate reads the DECLARED
  charset, never the bytes: a response that misreports its charset is not detected.
  A refusal answers `502`
  where the vendor reported success or a redirect — CredProx never reports success for
  bytes it withheld — and keeps the vendor's status on 4xx/5xx; a refusal logs one
  warning that says the body was refused, naming the class and the route, in place of
  the pass-through warning (which stays exactly on the paths that really forward). A
  response with no body (an empty body, a `HEAD` response, a bodiless redirect) is
  never refused — a declared non-zero `Content-Length` counts as a body except on a `HEAD`, where the method alone decides — so
  redirects keep working with the option on. Inspectable bodies — every readable
  charset above included — are still scrubbed, never refused; a secret that contains
  non-ASCII characters is matched only in its UTF-8 bytes. `FailClosed` requires `CredProx:Scrubbing:Enabled=true`; the
  combination with scrubbing switched off can refuse nothing and is now rejected at
  startup naming both keys.
- The consent-required `401` (`credprox.consent_required`) no longer relays a
  provider authorize URL that carries a secret. The guard scans the WHOLE URL —
  path, query and fragment — raw and percent-decoded (`+` read as a space), for
  two value sources: secrets this pipeline already injected for the request, and
  the credential's own configured secret VALUES — matched BY member name
  (`ClientSecret`, `SigningKey`, `Secret`, `Password`, one nesting level). The consent
  path exists only for custom credential providers (raising `ConsentRequiredException`
  is the plugin contract; no built-in provider does it), so a plugin whose option type
  names its member otherwise is not covered by this arm — the parameter-NAME rule below
  is the general guard, and a plugin must never put its secret into an authorize URL
  (a first-attempt consent has injected nothing yet, so the configured values are what
  the check can know).
  Independently, a top-level query or fragment parameter whose NAME contains
  `secret`, `assertion` or `password`, or is exactly `access_token` or
  `refresh_token`, drops the URL whatever its value (`;` separates parameters as
  well as `&`). Either way the consent problem itself still lands; the
  server-side log names the offending parameters — percent-escaped, never their
  values — or says the value sat outside any parameter value, in the path, the
  fragment, or a parameter name. Ordinary
  entry-point queries — `client_id`, `redirect_uri`, `state`, `id_token_hint` —
  still relay byte-for-byte, so consent flows are unaffected (M45 security
  finding F-9, widened in M47: the earlier build checked only exact four-name
  query matches against injected values).

## [0.13.1] - 2026-11-19

This is a security patch. Four fixes, no public API added, changed or removed:
credential acquisition and caller-token validation now refuse HTTP redirects
outright (affected: credential acquisition in every released version,
0.3.0-preview.1 through 0.13.0; caller-token validation in 0.11.0 through
0.13.0); the response scrubber also redacts JSON-escaped credential echoes
(affected: every version with response scrubbing, 0.7.0 through 0.13.0); the
scrubber's pass-through classes became operator-visible warnings; and
operator-facing messages at the credential-provider boundaries report the
exception type instead of relaying a provider's own message text. Upgrading
from 0.13.0 is a version bump: same public surface, same configuration,
behaviour unchanged except where a fetch used to follow a redirect or an
escaped echo used to pass unscrubbed.

**Documentation**: three operator guides ship with this release — a production
checklist, a credential-rotation runbook, and an upgrade guide.

### Security

- Credential acquisition and caller-token validation never follow HTTP redirects.
  A configured endpoint — a token endpoint, an OIDC discovery document, a JWKS
  address, or a login-exchange endpoint — that answered with a redirect to another
  address used to have the redirect target's response believed: outbound, a mint
  was read from a host nobody configured; inbound, the redirect target's key set
  decided which caller tokens authenticated. Every one of those fetches now
  refuses a 3xx outright — the refusal names the credential and never a redirect
  target or its body. Affected: credential acquisition in every released version
  (0.3.0-preview.1 through 0.13.0); caller-token validation in 0.11.0 through
  0.13.0. Upgrading fixes it. Three consequences to plan for. A host that supplied
  its own redirecting handler to a credential client now gets a refusal instead
  of the followed response. The rule each response is held to, exactly: a response
  stamped with an effective request URI at another address than the configured one
  (scheme, host, port or path — a differing query alone is ordinary) is refused; a
  3xx is refused whether or not it carries a stamp; a response with no stamp at all
  is accepted on that basis alone, because every transport CredProx ships stamps its
  responses and a hand-built response carries none. So a host handler that serves the
  configured endpoint keeps working whichever way it builds its response — stamped or
  unstamped — and only a response claiming to have ended at a different address is
  refused. And Azure hosts — whose token and secret fetches ride
  the Azure SDK's own transport rather than CredProx's clients — should close the
  same door where they build their credential or `SecretClient`: give the
  transport a primary handler with `AllowAutoRedirect = false` (measured: both
  legs follow a cross-host 302 by default). And an IdP that legitimately serves
  its JWKS or discovery document through a redirect now fails the credential
  `credential_unavailable` (HTTP 502) instead of being followed to the final
  address: configure the final URL directly.

- The response scrubber also removes echoed credentials that a vendor's JSON encoder
  escaped on the way out. An echo arriving as `+` spelled \u002b or `<`
  spelled \u003c — System.Text.Json emits those forms for `+`, `<`, `>`, `&`
  by default, and base64-shaped credentials carry `+` and `/` — reached the caller
  unscrubbed: the matcher only knew the raw and URL-encoded forms. It now reads
  through the escapes and writes the redaction onto the original escaped bytes, so
  the body stays exactly as parseable as it arrived, and a malformed escape is
  ordinary text that never throws. Escaped echoes survived in every version with
  response scrubbing (0.7.0 through 0.13.0); a JSON-escaped echo inside a
  `text/event-stream` payload remains the event framing's documented residue.

- The scrubber's pass-through classes are now operator-visible instead of silently
  inert. A response whose media type is non-text (`application/octet-stream` and
  friends) or missing entirely was forwarded byte-identical with no signal at all
  that an echoed credential in it reached the caller; each such class now logs one
  warning per route. Forwarding those bodies is unchanged behaviour — the warning
  exists so an operator can see a vendor echoing through a body the scrubber cannot
  open.

- Operator-facing messages at the credential-provider boundaries report the exception's
  **type**, never the provider's own message text. The catch-alls in credential attach,
  HMAC signing, the credential-registry rebind and the token-health probe relayed the
  provider's `Message` — safe while only built-in providers ran there, whose messages
  name the credential and the failure kind, but a third-party credential type or secret
  source is a message of its own, and that message can carry a secret value straight
  into an operator log or the health report. Those messages now carry the type name —
  `(InvalidOperationException)` — and nothing else; the rebind site no longer attaches
  the exception object either, since every real log provider renders an attached
  exception in full. Caller-facing responses are unchanged. This is defence in depth:
  a contract message that carries a value was already off-contract
  (docs/extending.md).

## [0.13.0] - 2026-11-19

This release makes the health switch really turn health off, fixes caller-key
rotation so a rotated key stops working from an upper-cased configuration
source immediately instead of at restart (the published 0.12.0 carries the
defective gate), and removes the per-request allocation the credential-attach
arms picked up in 0.12.0.

### Changed

- `CredProx:Health:Enabled=false` now means off: the probe loop and the `credprox`
  ASP.NET Core health check are no longer registered at all. Previously the switch
  stopped the probes but the `credprox` check stayed on the endpoint reporting Healthy
  with "No CredProx health probes have run yet" — a host that turned health monitoring
  off could not tell it apart from monitoring that had simply not run its first round.
  The health options, built-in probes and snapshot stay registered and resolvable
  (ADR-0006).

- Response features that share a stage now run after the secret scrubber regardless of
  registration order. A host that had registered its own response feature — or CredProx's
  error normalisation feature — before `AddCredProx` used to get it running before the
  scrubber inside `Stage.ShapeResponse`, where it could embed unscrubbed response bytes in
  `vendor_detail`. The scrubber is now pinned to the front of its stage; other same-stage
  features keep their relative order.

### Fixed

- The forwarder's measured-body hand-off no longer installs a per-request delegate
  on every CredProx-routed request. The hand-off shape travels as a flag on
  `CredProxRequestState` and the rewrite lives inside
  `CredProxRequestState.MeasureOutgoingBodyAsync`, removing the ~113 B per request
  the credential-attach arms carried since 0.12.0 (docs/benchmarks.md, "Accepted
  release-delta allocations"). The bytes flowing onward are unchanged.
- A host that feeds its caller configuration through an upper-cased source — an
  environment (`CREDPROX:CALLERS:…` keys arrive upper-cased) or a key-per-file
  mount — and rotates a caller's literal `KeyHash` without the configuration
  secret source firing kept admitting the retired key until restart: the rebind
  gate filtered caller keys case-sensitively while every consumer binds them
  case-insensitively, so the gate never saw the change. The rebind now sees it
  in any key casing. The published 0.12.0 carries the defective gate; upgrading
  fixes it.

## [0.12.0] - 2026-11-17

This release splits single features out of the `CredProx` package into small add-on
packages (ADR-0005). A host's setup is one core call plus the call of each package it
actually uses. The split is fail-closed in both directions: a credential naming a
packaged `Type` without its package fails startup naming the package to add, and a
configured feature section whose package is absent fails the same way — no written
configuration ever sits inert.

| Package | Carries | Setup from 0.11.0 |
|---|---|---|
| `CredProx` | the core pipeline: token cache, configuration secret stack, `StaticKey`, caller policy, header hygiene, audit, problem responses | the one call `AddCredProx(builder.Configuration)` replaces the granular `AddCredProxTokenCache` + `AddCredProxConfigurationSecrets` + `AddCredProxBuiltInCredentials` + `AddCredProxCredentials` (each stays public for hosts that want the control) |
| `CredProx.Abstractions` | the plugin contracts every other package builds on | unchanged — referenced transitively |
| `CredProx.OAuth` | `OAuthClientCredentials`, `TokenExchange`, `JwtAssertion` | add the package reference and call `AddCredProxOAuth()`; configuration is unchanged |
| `CredProx.Hmac` | `Hmac` request signing | add the package reference and call `AddCredProxHmac()`; configuration is unchanged |
| `CredProx.LoginExchange` | `LoginExchange` session-login credential | add the package reference and call `AddCredProxLoginExchange()`; configuration is unchanged |
| `CredProx.Operations` | the outbound throttle, the resilience adapter, credential health probes | add the package reference and call `AddCredProxThrottling()`, `AddCredProxResilience()` and `AddCredProxHealthProbes()`; configuration sections are unchanged |
| `CredProx.CallerKeys` | caller API keys | add the package reference; the call `AddCredProxCallerAuthentication()` is unchanged, and hosts referencing the moved types recompile |
| `CredProx.CallerTokens` | agent caller tokens (OIDC access tokens mapped to callers) | add the package reference; the call `AddCredProxCallerTokenAuthentication()` is unchanged, and hosts referencing the moved types recompile |
| `CredProx.AzureKeyVault` | the `TokenCredential` credential type over `Azure.Identity` | unchanged: `AddCredProxAzureTokenCredential(credential)` |
| `CredProx.Testing` | the conformance suites a third-party credential type runs against | unchanged |

### Added

- The `CredProx.Hmac` package [Experimental]: the `Hmac` credential type, its signer and
  the signing stage move out of the core into an add-on (ADR-0005), like the caller
  add-ons. The host adds the package and calls `AddCredProxHmac()`; configuration is
  unchanged (`Type: Hmac`), and a credential naming `Type: Hmac` without the package
  fails startup naming the package to add. New public seam for features that need the
  whole request body: `CredProxRequestState.MeasureOutgoingBodyAsync(maxBytes, ct)`
  counts the bytes itself and installs the measured copy as the body that flows onward —
  it returns `null` only when its own count passed the cap (so a stage answers `413` on a
  measured overrun and nothing else), any other failure keeps its own cause, and on the
  forwarder the read and the install both go through the request body the forwarder pumps
  at send time.
- The `CredProx.LoginExchange` package [Experimental]: the `LoginExchange` credential
  type, its options and its startup validator move out of the core into an add-on
  (ADR-0005), in the same shape. The host adds the package and calls
  `AddCredProxLoginExchange()`; configuration is unchanged (`Type: LoginExchange`), and a
  credential naming `Type: LoginExchange` without the package fails startup naming the
  package to add. The exchange semantics carry across unchanged — per-request template
  expansion through the core's shared §3.2 expander, the token cached per
  `(credential, partition)`, and failures that never name secret values or response
  bodies.
- The `CredProx.OAuth` package [Experimental]: the three OAuth-based credential types —
  `OAuthClientCredentials`, `TokenExchange` and `JwtAssertion` — with their options,
  validators and token clients move out of the core into an add-on (ADR-0005), in the
  same shape. The host adds the package and calls `AddCredProxOAuth()`; configuration is
  unchanged (the same `Type` values), and a credential naming one of these types without
  the package fails startup naming the package to add. The
  `Microsoft.IdentityModel.Protocols.OpenIdConnect` dependency travels with the package,
  so a host that does not use the OAuth types no longer carries it; the in-memory token
  cache stays in the core, as ADR-0005 records.
- The `CredProx.Operations` package [Experimental]: the outbound throttle, the
  resilience adapter and the credential health probes move out of the core into an
  add-on (ADR-0005), in the same shape. The host adds the package and calls
  `AddCredProxThrottling()`, `AddCredProxResilience()` and
  `AddCredProxHealthProbes()`; configuration is unchanged
  (`CredProx:Throttling`, `CredProx:Resilience`, `CredProx:Health`), and a configured
  section whose feature is not registered fails startup naming the package to add — a
  written limit never sits inert. The pipeline placement is unchanged: resilience
  (Order 0) innermost inside one throttle permit (Order 10), both after signing. The
  `Microsoft.Extensions.Http.Resilience` and `Microsoft.Extensions.Diagnostics.HealthChecks`
  dependencies travel with the package; caller budgets and the kill switch stay core
  caller policy, on the `FixedWindowRateLimiter` the throttle now shares.
- `CredProxConfigValidation.RejectUnknownKeysAtStartup` [Experimental]: the fail-closed
  unknown-key rule (M17, §3.3) for an add-on package that owns a top-level `CredProx:*`
  section — allowed keys come from the package's options type by reflection, and an
  unknown key refuses startup exactly like a core section does. The three operations
  registration methods call it for `CredProx:Throttling`, `CredProx:Resilience` and
  `CredProx:Health`.
- `SecretValues.ResolveIfReferenceAsync` [Experimental]: the rule for an option value
  that is either a `secret:` reference or a literal is now a public seam — a reference
  resolves through the credential's scoped accessor, a literal passes through untouched —
  so an add-on credential type resolves its configured secret values through the same
  single core implementation the built-in types use instead of copying the rule.
- The caller-authenticator seam [Experimental]: `AddCredProxCallerAuthenticator<T>` lets
  your own code decide who a caller is, and CredProx applies the caller configuration —
  operation rules and header hygiene — around it.
- `AddCredProxCallerPolicy` [Experimental]: registers the `CredProx.Caller` authorization
  policy for middleware-enforcing hosts, naming every registered caller scheme — the
  built-in caller-key (and, when installed, caller-token) schemes and any caller
  authenticator you registered.
- `CredProxProblemResponses` [Experimental]: the problem-shaped refusals CredProx answers
  with (unknown caller, over-budget, refused destination, …) as callable helpers, so your
  own pipeline stages answer in the same shape the proxy uses.
- `HeaderHygieneFeature` now has a public constructor `(CredProxCoreOptions,
  IConfiguration)`, so a host can construct the header-hygiene stage directly; the
  feature registration path is unchanged.
- The caller-registry contributor seam [Experimental]: `ICallerRegistryContributor` lets a
  package build its derived data about the caller registry inside the very bind that
  accepted it — once at host start and once at every accepted live rebind — and commit it
  together with the registry as one `CallerRegistryGeneration`, swapped atomically. A
  contributor that fails refuses the bind exactly like a refused shape: startup fails, or
  the previous generation (registry and all committed data) keeps serving and one error
  line names the reason. Readers take `CallerRegistryProvider.CurrentGeneration` and get
  the registry and every contributor's data as one snapshot — derived data can never
  drift from, or be poisoned by, the configuration the registry was built against.
  Register with `AddCredProxCallerRegistryContributor<TContributor>`.
- The caller-registry validation seam [Experimental]: `ICallerRegistryValidator` lets a
  package — or your own host code — contribute rules about `CredProx:Callers` that the
  core must not learn, and CredProx runs every registered validator over the complete
  caller registry at host start AND on every live configuration rebind: a refused start
  stops the host, a refused live edit never takes effect — the previous registry keeps
  serving and the validator's reason is logged. Register with
  `AddCredProxCallerRegistryValidator<TValidator>`.
- The `CredProx.CallerTokens` package [Experimental]: agent tokens (M39, ADR-0004) move
  out of the core into their own package, so a host that authenticates callers with API
  keys alone no longer carries the JWT bearer handler. Same configuration keys
  (`CredProx:CallerToken`, `CredProx:Callers:<id>:TokenClientIds`), same scheme name, same
  guarantees; the host adds a package reference — the registration call
  `AddCredProxCallerTokenAuthentication` is unchanged.
- The `CredProx.CallerKeys` package [Experimental]: caller API keys (M6) move out of the
  core into their own package, so a host that authenticates callers with tokens alone no
  longer carries the key layer. Same configuration keys (`CredProx:CallerAuth`,
  `CredProx:Callers:<id>:Keys`), same scheme name, same guarantees; the host adds a
  package reference — the registration call `AddCredProxCallerAuthentication` is
  unchanged.
- `CredProx:CallerToken:RequireHttpsMetadata` [Experimental]: the https requirement on the
  authority's published metadata is now a configuration key — `true` by default, the
  production setting, because a caller-token path that accepts http metadata accepts a
  forged key set — so an offline run can point at a plain-http issuer stub from its
  environment config file instead of mutating the bearer options in host code. The
  opt-out is fail-closed: `false` is accepted only when `Authority` is http on a loopback
  host (`localhost`, `127.0.0.1`, `::1`); any other `Authority` combined with `false`
  refuses startup naming both keys, so a copied dev setting cannot quietly disable
  https metadata in production.
- `AddCredProx(IConfiguration)` [Experimental]: the one core registration — the token
  cache, the configuration secret stack, the built-in `StaticKey` credential type and the
  credential binder in a single idempotent call. A host then adds only its package calls
  (`AddCredProxCallerTokenAuthentication`, `AddCredProxOAuth`, …); the granular core calls
  stay public for hosts that want control, and the audit log stays the explicit
  `AddCredProxAudit` it has always been.

### Changed

- A caller identity that authenticates but is not among the configured callers is now
  refused with 401: a credential is honoured only for a caller you configured.
- Registering a caller authenticator while no caller is configured under
  `CredProx:Callers` now refuses to start, instead of quietly refusing every request.
- `CredProx` no longer depends on `Microsoft.AspNetCore.Authentication.JwtBearer`; the
  caller-token package does.
- HMAC body signing handles streamed bodies on the forwarder path: the size cap is decided
  by bytes the signing stage counted itself — a body exactly at the cap is forwarded whole
  with its measured length and signature, and 413 `credprox.body_too_large_to_sign` answers
  only a measured overrun, which is never signed or forwarded. Other body-read failures
  keep their own cause instead of being reported as a size cap.
- Caller keys are now served as one accepted unit with the caller registry, not as a
  lazily-rebuilt table. The `CredProx.CallerKeys` hashed key table is built eagerly inside
  the bind that accepted the registry — at host start and at every accepted live rebind —
  through the contributor seam above, and committed with the registry as one generation.
  A key whose `secret:` reference cannot be resolved no longer keeps a stale table
  serving quietly: it refuses host start, and refuses a live rebind — the previous
  registry and table keep serving — with one error line naming caller and key.
  `ConfigCallerStore` is now constructed from `CallerRegistryProvider` and `TimeProvider`:
  it reads no configuration and resolves no secret on the request path.
  `CallerRegistryProvider` now also rebinds on a configuration reload, not only when the
  secret source signals a change (the pre-existing constructor keeps its former trigger
  set). Malformed `KeyHash` declarations are part of the aggregated
  `OptionsValidationException` that names them at startup; resolving a `secret:`
  reference is the table contributor's alone (once per bind), so a reference that cannot
  resolve refuses the bind there instead — startup fails, or the previous generation
  keeps serving.

- One observed change performs exactly one caller-registry bind ATTEMPT in the default
  callback order; a host that registers its own reload callback on the shared
  configuration before the source's callback measures two binds for that reload — both
  safe, no signal dropped. The provider no longer double-watches the common host: the built-in `ConfigurationSecretSource` fires
  its own change token on every reload of its configuration root, so when the source is
  that source over the watched root, the provider watches that token alone — one reload,
  one trigger. Where a host's source is not backed by the watched configuration, both
  watches stay registered and a trigger whose inputs match the last bind attempt's is
  dropped with one debug line, where it used to bind again. A refused reload therefore
  writes one error line per attempt and an accepted one resolves each contributed secret
  exactly once; in a both-watches host a reload that changes nothing the caller registry
  reads logs no rebind, while in the single-watch host every reload is a source signal —
  the provider cannot tell a no-op reload from a rotated secret, and one honest bind per
  reload is the promise. A genuine change — a `CredProx:Callers` value, or a fresh
  secret-source signal — always rebinds: a transient bind failure recovers on the next
  signal even though configuration is unchanged, and a rotated secret rebinds even though
  no configuration value moved.
- Secret-resolution failures name the reference or key and the source exception's TYPE,
  never the source's own message: an unresolvable `secret:` reference now reads
  `could not be resolved (source exception <Type>)`, and a caller key's `secret:`
  `KeyHash` likewise. A throwing secret source can no longer carry its message text —
  which can quote a value — into user-visible startup or rebind errors.
- `secret:` references in a `KeyHash` are checked by shape at validation and resolved
  once per bind, not resolved twice. The contributed key rules now accept any
  non-empty `secret:` reference unseen — a bare `secret:` is refused as an empty
  reference — and the eager table contributor is the sole resolver: each declared secret
  is read exactly once per bind, and a reference that resolves to something other than a
  `sha256:<hex>` hash still refuses the same bind.
- `ICallerRegistryContributor.Contribute` [Experimental, unreleased] no longer takes a
  `CancellationToken`: the core runs the build inside the bind, which runs inside a
  configuration-change callback — nothing there is cancellable, so the contract is
  plainly synchronous.

### Breaking

- The `Hmac` and `LoginExchange` credential types are no longer part of the `CredProx`
  package (ADR-0005). Removed from it: `HmacOptions`, `HmacAlgorithm`,
  `HmacSignatureEncoding`, `HmacTimestampFormat`, `HmacProvider`, `HmacSignFeature`,
  `LoginExchangeOptions`, `LoginExchangeCredentials`, `LoginExchangeResponse` and
  `LoginExchangeProvider`. Replacements: add the `CredProx.Hmac` /
  `CredProx.LoginExchange` package reference and call `AddCredProxHmac()` /
  `AddCredProxLoginExchange()`; the types are unchanged there, the configuration keys
  and the `Type` discriminator are unchanged, and the credential types resolve through
  the same public registration seam any third-party type uses. Hosts that do not add a
  package keep working — a credential naming the packaged type without it fails startup
  naming the package to add.
- The `OAuthClientCredentials`, `TokenExchange` and `JwtAssertion` credential types are
  no longer part of the `CredProx` package (ADR-0005). Removed from it:
  `OAuthClientCredentialsProvider`, `OAuthClientCredentialsOptions`,
  `OAuthClientAuthentication`, `TokenExchangeProvider`, `TokenExchangeOptions`,
  `TokenExchangeMode`, `JwtAssertionProvider`, `JwtAssertionOptions`,
  `JwtAssertionAlgorithm` and `JwtAssertionExchange`. Replacements: add the
  `CredProx.OAuth` package reference and call `AddCredProxOAuth()`; the types are
  unchanged there (namespaces included), the configuration keys and the `Type`
  discriminators are unchanged, and `IRequiresInboundToken` — implemented by
  `TokenExchangeOptions` — stays in the core. Hosts that do not add the package keep
  working — a credential naming one of these types without it fails startup naming the
  package to add. This is binary-breaking for the moved types (different assembly);
  recompile against both packages.
- The outbound throttle, the resilience adapter and the credential health probes are
  no longer part of the `CredProx` package (ADR-0005). Removed from it:
  `ThrottleOptions`, `ThrottleClusterOptions`, `ResilienceOptions`,
  `ResilienceClusterOptions`, `CredProxHealthOptions`, `AddCredProxThrottling`,
  `AddCredProxResilience` and `AddCredProxHealthProbes`. Replacements: add the
  `CredProx.Operations` package reference and call the same-named `Add` methods; the
  configuration sections, options shapes and problem responses are unchanged there, and
  a configured section whose feature is not registered fails startup naming the package
  to add. `FixedWindowRateLimiter` stays in the core — caller budgets are core policy —
  and is now the public limiter the Operations throttle uses. A host that configures
  `CredProx:Throttling`, `CredProx:Resilience` or `CredProx:Health` without the package
  now fails startup instead of ignoring the section. This is binary-breaking for the
  moved types (different assembly); recompile against both packages.
- The caller-key types now live in `CredProx.CallerKeys` instead of `CredProx`
  (namespaces unchanged): `AddCredProxCallerAuthentication`, `CallerKeyOptions`,
  `ICallerStore`, `CallerKeyMatch`, `ConfigCallerStore` and the request-path handler
  `CallerKeyAuthenticationHandler`. The public `CallerKey` model type
  is removed outright rather than moved — a key entry is configuration the package
  validates, and its hash material never leaves the store. The `CallerBinder` two-argument
  constructor (`configuration`, `accessorFactory`) is collapsed into the one constructor
  that also takes contributed rules; pass an empty rule list where you passed none. The
  `HeaderHygieneFeature` constructor taking `IEnumerable<CallerKeyOptions>` is replaced by
  the `(CredProxCoreOptions, IConfiguration)` one named under Added. This
  is binary-breaking for the removed members (pre-1.0 experimental surface); recompile.
  The scheme name's
  public constant is now `CallerKeyOptions.Scheme` (same value) and
  `CredProxAuth.CallerKeyScheme` is no longer public. `CallerDefinition` no longer
  carries `Keys` — the keys package reads that key from configuration itself, and
  entry-shape validation (missing or double-listed `KeyId`, malformed `KeyHash`,
  unparseable `ExpiresAt`, unknown fields under a `Keys` entry) rides the
  caller-registry validation seam: host start AND every live rebind, a refused rebind
  keeping the previous registry serving, with the same verbatim error messages as
  before the split. Without the package the entries are inert — no key can authenticate
  and nothing validates them. This is binary-breaking for the moved types (different
  assembly); recompile against both packages.
- The caller-token types now live in `CredProx.CallerTokens` instead of `CredProx`
  (namespaces unchanged): `AddCredProxCallerTokenAuthentication`, `CallerTokenOptions`,
  `ICallerTokenMapper`, `CallerTokenMapping`, `DefaultCallerTokenMapper`. The scheme name's
  public constant is now `CallerTokenOptions.Scheme` (same value) and
  `CredProxAuth.CallerTokenScheme` is no longer public. `CallerDefinition` no longer
  carries `TokenClientIds` — the token package reads that key from configuration itself,
  and entry-shape validation (blank, padded or double-listed client ids) rides the
  caller-registry validation seam above: host start AND every live rebind, a refused
  rebind keeping the previous registry serving. The same config was already refused
  before the split — at the registration call rather than at host start — so the visible
  change is timing, plus the rebind guarantee a registration-time check could never have:
  drift into a refused shape after start is refused too. (Consequence: a host that
  registers the services but never starts the host is no longer refused at registration.)
  Without the package the entries are inert — no client id can authenticate and nothing
  validates them. This is binary-breaking for the moved types (different assembly);
  recompile against both packages.

### Fixed
- A caller whose request waits out a vendor pause is now forwarded once the pause ends, even
  when the wait timer wakes a fraction of a millisecond early; such a request used to be
  answered `429 credprox.throttled` for a cluster that had just become ready. A pause - or an
  extension of it that arrives while the request waits - that outlasts `MaxQueueWait` still
  answers `429`.

## [0.11.0] - 2026-11-16

Agent tokens (M39): an agent presents a short-lived Microsoft Entra (or any OIDC) access
token instead of a stored secret, and Entra app roles narrow it to named rules — a token
gets exactly the operations its roles name, and a caller without named rules admits no
token. The documentation leads with the most useful examples and the Spotify example is
removed (M40). Minor bump: the caller-token API is additive and the release carries one
Breaking change — the caller contract surface (`CallerDefinition`, `CallerOperationRule`,
`CallerIdentity`) collapses to single constructors with optional parameters; migration is
a recompile, and existing positional call sites need no edits, except that deconstructing a
`CallerIdentity` now takes three variables (see Breaking).

### Added

- Caller tokens for agents (M39, ADR-0004; sample E19 `samples/AgentTokens`):
  `services.AddCredProxCallerTokenAuthentication(configuration)` registers a stock JWT
  bearer scheme (`CredProxAuth.CallerTokenScheme`) that validates short-lived Entra / OIDC
  access tokens, configured under `CredProx:CallerToken` (`Authority`, `Audience`, optional
  `MaxTokenAge`). A caller accepts tokens from the clients listed in its new
  `TokenClientIds`; operation rules gain an optional `Name`, and a token gets exactly the
  operations whose names appear in its `roles`/`scp`. New public types:
  `CallerTokenOptions`, `ICallerTokenMapper` with `DefaultCallerTokenMapper`,
  `CallerTokenMapping`, `CallerRequestScopes`, and `CallerIdentity.ClientId`. Caller API
  keys keep working unchanged; a request may use either.
- Caller-token handler swap point (M39, ADR-0004):
  `AddCredProxCallerTokenAuthentication` takes an optional `registerScheme` callback.
  When supplied it runs instead of the stock JWT bearer registration, so a host can
  register its own validation handler under `CredProxAuth.CallerTokenScheme`
  (`Microsoft.Identity.Web`, another OIDC issuer, an introspection handler) without the
  scheme-collision throw and without leaving `CallerTokenOptions` unregistered; the
  required `Authority`/`Audience` checks apply to the default path only, and
  `MaxTokenAge` still binds in both. A host that only tunes the stock handler uses the
  standard `PostConfigure<JwtBearerOptions>(CredProxAuth.CallerTokenScheme, …)`.
- Caller-token authentication claim-shape disclosure (M39, ADR-0004): the caller-token
  scheme sets `MapInboundClaims = false`, so a caller token's claims reach the mapper and
  the host's `HttpContext.User` under Entra's raw names — `roles`, `scp`, `azp`, `appid`,
  `uti` — and the stock JWT bearer rename to the long claim types never happens on this
  scheme. `RoleClaimType` is pinned to the raw `roles`, so `ClaimsPrincipal.IsInRole`
  keeps working for hosts on the token path. The claim names are configuration, not
  code: `CallerTokenOptions.ClientClaimNames` (default `azp`, `appid`) and
  `CallerTokenOptions.ScopeClaimNames` (default `roles`, `scp`) let an OIDC issuer that
  names the client id or the scopes differently be met by configuration.

### Changed

- Caller tokens require named rules: a token gets exactly the operations its roles name;
  a caller without named rules admits no token (M39, ADR-0004). The token's scope set
  intersects the caller's operation rules through the rule `Name` only: an unnamed rule
  admits no token (it stays a caller-key-path rule), a token whose roles name no rule
  gets nothing, a token carrying no roles at all is denied, and a caller that declares no
  operation rules denies every token request — all with the existing
  `403 credprox.operation_not_allowed`. The caller-key path is byte-for-byte unchanged:
  an empty allow-list there is still opt-out.
- `CredProx:CallerToken:MaxTokenAge` (M39) is now enforced by the CredProx caller-
  authentication stage before any `ICallerTokenMapper` runs, so replacing the mapper
  cannot drop the bound; an `iat` more than the JWT bearer handler's default five-minute
  clock skew in the future is rejected as well. The value must be greater than zero and
  less than 24 h — anything else now refuses startup — and is written `d.HH:mm:ss`: a
  bare number binds as days (`15` is fifteen days; fifteen minutes is `00:15:00`). It is
  read once at startup; changing it requires a restart.
- Diagnosability of refused caller tokens (M39): the authentication and operation stages
  log the refusal reason server-side (stale token, unlisted client, no matching named
  rule); response bodies are unchanged. A caller that lists `TokenClientIds` but names no
  operation rule logs one startup warning naming it ("this caller can never admit a
  token") — the host starts and its caller-key path keeps working.
- Configuration hardening (M39): an `Operations:N:Name` with leading or trailing
  whitespace is refused at startup naming the caller and rule index, like padded
  `TokenClientIds` entries already were, instead of binding and matching nothing.

### Breaking

- The caller contract surface collapses to single constructors with optional parameters
  (M39; pre-1.0, no released consumer is affected). Removed: `CallerDefinition`'s
  four-argument constructor `(String, IReadOnlyList<CallerKey>,
  IReadOnlyList<CallerOperationRule>, CallerLimits)`, `CallerOperationRule`'s
  three-argument constructor `(String, IReadOnlyCollection<String>,
  IReadOnlyCollection<String>)`, `CallerIdentity`'s two-argument constructor
  `(String, String)` and its two-argument `Deconstruct`. Replacements:
  `CallerDefinition(callerId, keys, operations, limits = null, tokenClientIds = null)`,
  `CallerOperationRule(route, methods, pathPatterns, name = null)`, and the positional
  record `CallerIdentity(CallerId, KeyId, ClientId = null)`. Migration: recompile against
  this package — existing positional call sites are source-compatible and need no
  edits; deconstruct with three variables
  (`var (callerId, keyId, clientId) = identity;`) or read the properties.

## [0.10.0] - 2026-11-15

Token lifetime policy unified across all three credential providers (M38): every
vendor-stated expiry (`expires_in`, `expires_at`) now follows the same accept, cap
and reject rules on `OAuthClientCredentials`, `TokenExchange` and `JwtAssertion`,
each with once-per-credential notices. The only public surface change is the
additive optional-`ILogger` constructor overloads on `TokenExchangeProvider` and
`JwtAssertionProvider`; no existing API changed.

### Added

- `TokenExchangeProvider` and `JwtAssertionProvider` gained additive constructor
  overloads with an optional `ILogger<T>` parameter (M38), used for the once-per-credential
  lifetime notices. The existing constructors are unchanged, and hosts with no logging
  registered build and run the providers exactly as before.

### Changed

- Token lifetime policy, outcome A (M38): `TokenExchange` and `JwtAssertion` now reject
  a non-finite or thousands-grouped `expires_in` through the protocol-violation path,
  the same rule the OAuth client-credentials provider has since 0.9.4 (M37 A1): nothing
  is cached, the error names the field and the credential id, never the value or the
  token. `JwtAssertion` keeps its documented precedence — an unusable `expires_in`
  still gives way to a valid `expires_at`, and only rejects when nothing usable
  remains. Zero, absent and JSON-null values keep the `DefaultLifetime` fallback on
  all three providers, unchanged. No public API change.
- Token lifetime policy, outcome B (M38): all three providers (`OAuthClientCredentials`,
  `TokenExchange`, `JwtAssertion`) now also reject a non-empty, non-numeric `expires_in`
  string (`"abc"`, `"0x10"`, non-ASCII digits) through the same protocol-violation path —
  nothing cached, the error names the field and the credential id, never the value. The
  empty string `""` means "no stated expiry": it keeps the `DefaultLifetime`/precedence
  fallback but now logs one warning per credential, mirroring the existing zero-lifetime
  notice. `TokenExchangeProvider` and `JwtAssertionProvider` gain optional-`ILogger`
  constructor overloads for these notices (additive; the existing constructors are
  unchanged). `JwtAssertion`'s rejection message now reads "an invalid `expires_in`
  value", covering all rejected shapes.
- Token lifetime policy, outcome C (M38): an accepted vendor lifetime above 24 hours is now
  capped to 24 hours on all three providers, with one warning per credential. Values too
  large for a `TimeSpan` (`1e12`, `1e300`) are capped too — they previously surfaced as a
  generic "malformed response" error through the overflow path; they now cache normally on
  the capped clock. `JwtAssertion`'s cap rides after its documented precedence, so a
  far-future `expires_at` is capped to now + 24 hours as well. The cap applies only to
  vendor-supplied lifetimes — the configured `DefaultLifetime` is never capped. No new
  option; no public API change.
- Token lifetime policy, outcome D (M38): `JwtAssertion`'s `expires_at` is now read with an
  invariant ISO-8601 grammar instead of the host culture: an offset-less value means UTC,
  not host-local wall time (a non-UTC host previously shifted the cached expiry by its UTC
  offset), and host-culture dotted formats like `"15.11.2026 22:00:00"` are no longer
  accepted — they now fall back with a warning, as unparseable values always should have.
  A JSON-number `expires_at` is accepted as epoch seconds (GitHub-App-style responses emit
  it). Absent and JSON-null keep the silent fallback. Values that already carry an
  explicit offset or the UTC designator `Z` — the shape the shipped GitHub App and Azure
  Container Apps samples emit — are read exactly as before. No public API change.
- Token lifetime policy, past expiry (M38): `JwtAssertion` now treats an `expires_at` that is
  already at or before the current time as unusable — the same class as a negative
  `expires_in` — whether ISO text or epoch seconds (`0` and exactly-now included). When the
  response states no other usable expiry, it is rejected through the protocol-violation
  path: nothing is cached, the error names the field and the credential id, never the
  value. A usable `expires_in` still wins the documented precedence, and a future
  `expires_at` is unaffected. No public API change.
- The benchmark regression gate (`scripts/bench-compare.sh`): the two Overhead-suite
  SSE arms (`SsePlain`, `SseCredProx`) now WARN above the +12% allocation allowance
  instead of failing, and hard-FAIL only above 2.5× the baseline allocation
  (per-arm `GROSS_ALLOC_FAIL_MULT`, keyed by exact `(suite, method)` pair). The
  interleaved A/B attribution of 2026-11-15 showed the released 0.9.4 code failing
  its own +12% FAIL at the same rate as the candidate — 2 of 3 quiet-gated passes
  each, with no changed code in the arm's path — so that FAIL could not identify a
  code change; a gross regression (2.5× and above) still fails. Every other arm is
  unchanged. Evidence: `docs/benchmarks.md`. No library change.

## [0.9.4] - 2026-11-15

Library hardening (M37) only — the vendor `expires_in` is parsed with the canonical
JSON-number grammar on all three credential providers. Negative values reject through
the protocol-violation path on all three; non-finite and thousands-grouped values
reject on the OAuth client-credentials provider, while the other two providers keep
the `DefaultLifetime` fallback, pending the lifetime-policy decision. Nothing is
cached on any rejection; no public API change (`src/` additions are internal types).

### Changed

- The benchmark regression gate (`scripts/bench-compare.sh`) hardened (M37):
  a new-run arm with `Statistics.N` below `N_FLOOR` (10) warns and every `ok`
  line prints N and P95; `[Params]` rows keep `Parameters` in the comparison
  key and a row duplicated in title AND parameters FAILs; a `RATIO-SKIPPED`
  arm counts (FAIL in fail-mode suites, WARN in warn-mode ones) so the summary
  never reads clean while a timing gate sat out; `ALLOW_PARTIAL=1` with zero
  methods compared FAILs; inverted `RATIO_WARN`/`RATIO_FAIL` refuses to start
  (exit 2). The SSE workload now measures real per-event redaction over a
  bounded three-event stream, the Overhead baseline was re-captured for it,
  and the SSE allocation allowance is re-ruled 8% → 12% on a measured six-pass
  band: max upward excursion over the reference is +1,520 B (10.5%), so 12%
  covers the noise and misses no regression above +1,736 B on the SSE arms
  (`docs/benchmarks.md`, `baselines/0.9.3/MACHINE.md`).
- `TokenExchangeProvider` and `JwtAssertionProvider` now reject a negative `expires_in` — the caller gets `credprox.credential_unavailable` and nothing is cached, where a `DefaultLifetime` token was cached before (see the Fixed entry for the full contract, including the `expires_at` precedence `JwtAssertionProvider` keeps).

### Fixed

- `OAuthClientCredentialsProvider` now rejects a token response whose `expires_in`
  is a non-finite numeric string (`"Infinity"`, `"-Infinity"`, `"NaN"`) or
  thousands-grouped (`"1,000"`). The old `double.TryParse` overload accepted
  `Infinity`/`-Infinity` only under the invariant culture (an
  InvariantGlobalization host); under ICU cultures the non-finite symbol is
  `∞`, so those two names do not parse there (`NaN` parses under several ICU
  cultures), while exponent overflow (`"1e400"` = +∞) arrives the same way on
  every host. Whatever did parse as non-finite fell silently through to
  `DefaultLifetime` — a token minted from a nonsense expiry was cached and
  served for a full hour. Rejection
  follows the M33 negative-`expires_in` protocol-violation path: nothing cached,
  `credprox.credential_unavailable`, and a message naming the field and the
  credential id, never the value or the token. String `expires_in` now parses
  with the canonical JSON-number grammar (`NumberStyles.Float`,
  `CultureInfo.InvariantCulture`) instead of the machine's current culture with
  thousands grouping. Grouped digits are rejected deliberately: `expires_in` is
  a JSON number, and a grouped string parses only under some cultures — accepting
  it would make the cached token lifetime depend on the machine's current
  culture, and rejecting a value that is unmistakably a malformed number is the
  safer default over a silent fallback. The `expires_in: 0` one-warning
  `DefaultLifetime` fallback is unchanged.
- `TokenExchangeProvider` and `JwtAssertionProvider` parse a string `expires_in`
  with the canonical JSON-number grammar (`NumberStyles.Float`,
  `CultureInfo.InvariantCulture`), as the OAuth provider now does: on a
  decimal-comma host `"3600.9"` cached a ~10-hour lifetime (and `"1,000"`
  collapsed to one second), so the cached token lifetime no longer depends on
  the machine's current culture. Both also reject a negative `expires_in`
  through the M33 protocol-violation path — nothing cached, the message naming
  the field and the credential id, never the value or the token. The ordering
  differs where an absolute expiry exists: `TokenExchangeProvider` has no
  absolute-expiry field, so a negative `expires_in` always rejects;
  `JwtAssertionProvider` treats it as unusable rather than an instant throw — a
  valid `ExpiresAtField` keeps precedence, and only a negative value with no
  usable `expires_at` rejects. Zero stays its own unchanged branch in both:
  never rejected, falling back to `DefaultLifetime` (and, in
  `JwtAssertionProvider`, to a valid `expires_at` first).

## [0.9.3] - 2026-11-11

Samples, documentation, CI and benchmark reference data only — no library or public API change.

### Added

- New example E18 `samples/CallerApiKey`: caller API keys as pure configuration.
  A route requires `X-API-Key`, the key is validated against a secret-backed
  SHA-256 store (the hash is itself a `secret:` reference), a missing key and a
  wrong key get the same 401 with nothing echoed back, and the key is stripped
  before forwarding — the upstream stub's journal proves it never arrives.

### Changed

- The benchmark regression gate (`scripts/bench-compare.sh`) applies a per-arm
  allocation allowance keyed by exact `(suite, method)` pair:
  `TokenCacheBenchmarks.SingleFlight` — 64 concurrent waiters whose allocation
  follows scheduling, measured band 23,444–23,520 B at unchanged library code —
  gets max(32 B, 1% of the baseline); the SSE arms keep 8%; every other arm keeps
  the flat 32 B default. The applied allowance prints on every gated arm
  (`docs/benchmarks.md`).
- Example E6 `samples/ADP` now mirrors the known-working certificate
  arrangement: OAuth client credentials (Basic client auth, query-string grant
  kept verbatim) plus **one named mTLS connection presented on both the token
  call and the API calls**, with the certificate supplied as a base64
  passwordless PKCS#12 (PFX) — the Key Vault certificate backing-secret format
  (PEM bundles are auto-detected too). The offline stack enforces the
  certificate for real (nginx `ssl_verify_client on`, verified subject logged
  per path), records the measured token-request wire shape, and adds a Key
  Vault variant whose live certificate rotation reaching new connections is
  witnessed offline against a loopback stub.
- `docs/vendors/adp.md` matches the sample: corrected token URL, PFX/certificate
  guidance, the two-hop `Connection` wiring, and what is verified offline versus
  what needs a real ADP account.

Samples, documentation, CI and benchmark reference data only — no library or public API change.

### Fixed

- **The ADP sample's (E6) documented real-vendor switch could not work as written in
  0.9.0–0.9.2.** Two defects combined to drop the credentials silently: (a) the README
  exported the secrets under hyphenated names, which bash `export` rejects
  ("not a valid identifier"), so the values never reached the environment; and (b)
  `appsettings.RealAdp.json` declared `ClientId` and `Secrets` as empty placeholders,
  and a JSON source added after the environment overrides exported values — so even a
  correctly exported name was shadowed. Both are fixed: the variant file now commits
  only endpoint facts, and the README's export command works as written in bash, zsh
  and other POSIX shells. If you followed the old instructions, re-export as the current
  README shows: `CredProx__Credentials__adp__ClientId`,
  `CredProx__Secrets__adpClientSecret`, `CredProx__Secrets__adpClientCert`. The
  sample's smoke now runs regression guards over both documented switches.
- The **Spotify and MicrosoftGraph sample READMEs** carried the same unusable
  instruction (`export CredProx__Secrets__<hyphenated>=...`, which bash rejects), as did
  the QuickStart's env-var hint. Their published secret names are unchanged — hyphens
  are valid Key Vault names — but the delivery instruction now uses a bash-valid form
  (`env 'CredProx__Secrets__<name>=...' dotnet run`, or `dotnet user-secrets set`),
  and every corrected command was proven by running it exactly as written.
- **Migration note:** the ADP sample's secret names changed — `adp-secret` →
  `adpClientSecret`, `adp-cert` → `adpClientCert` (camelCase so the environment
  variables export cleanly). Key Vault object names follow: a vault secret named
  `CredProx--Secrets--adpClientSecret` (or `...adpClientCert`) lands as the config key
  the sample now reads.

## [0.9.2] - 2026-11-10

### Added

- Benchmark regression tracking (M34): the repository now carries a BenchmarkDotNet
  suite (`tests/CredProx.Benchmarks`) with a committed reference run per release, a
  comparison gate (`scripts/bench-compare.sh`) that fails on allocation regressions
  and warns on latency drift, and a documented procedure (`docs/benchmarks.md`).
  Every release is measured against the published previous release before it ships.

### Fixed

- Scrubbing buffer dispose window (M35): a read in flight
  when the response stream was disposed could write into, or copy from, a pooled
  buffer the pool had already handed to a new owner — cross-request exposure on
  both the pending response buffer and the output batch. Ownership now transfers:
  dispose defers each buffer's return to the last in-flight reader, which discards
  what landed late and throws `ObjectDisposedException`; post-dispose reads refuse
  on every path. Internals only. The pooling itself is new in this release, so the
  cross-request window never shipped.
- Scrubbing streams no longer keep reading the upstream after dispose. In 0.9.1 a
  scrubbing stream disposed while a read was in flight could keep issuing reads to
  the upstream response; it now stops, and a read after dispose throws
  `ObjectDisposedException`. Not reachable through the default YARP response copy,
  which disposes the stream only after its last read completes; this closes it for
  consumers that dispose a stream with a read outstanding.

### Performance

- Scrubbing hot-path allocation reduction (M35): the scrub batch and the pending
  response buffers are now pooled (`ArrayPool<byte>` seam, internals only — no
  public API change), returned cleared, and grown by rent-copy. Measured per
  request against the committed 0.9.1 baseline: response scrubbing on an OAuth
  cache hit 42,650 B → 9,729 B (about 77% less); ratio to the plain-YARP control
  arm 7.5× → 1.7×; scrubbed SSE connections 116,243 B → 81,129–88,747 B, a 24–30%
  reduction (SSE allocations vary run to run, so the figure is a range across three
  independent runs, not a point). Streaming
  semantics, redaction scope and the public API are unchanged.

## [0.9.1] - 2026-11-09

### Added

- The soak and failure-injection harness (`tools/m33-soak`) and its testing report
  (`docs/testing-report-m33.md`) are now in the repository: a compose-based fault
  battery (clock skew, vendor throttling and failure, secret rotation) with k6 load
  scenarios and a documented verdict procedure.

### Fixed

- **A negative `expires_in` no longer parks the token cache.** The
  `OAuthClientCredentials` provider treated a negative `expires_in` like an absent
  one and fell back to `DefaultLifetime` (1 h), so a token already expired at mint
  time was cached and served for up to an hour — against a real vendor, a full hour
  of requests carrying a token it will reject. A negative `expires_in` (number or
  numeric string) is now a protocol violation: the token response is rejected through
  the same path as any unusable response — callers get the documented
  `credential_unavailable` (502) problem shape and nothing is cached — and the
  warning names the field and the credential id, never the value or the token.
  `expires_in: 0` keeps falling back to `DefaultLifetime` (some IdPs use 0 for "no
  stated expiry") and now logs one warning per credential.

## [0.9.0] - 2026-11-08

### Changed

- **BREAKING — TokenExchange: https is required for inbound-validation key material by
  default.** The authority discovery document and any directly configured `JwksUri`
  carry the keys that validate **inbound** user tokens; over plain http anyone
  on the network path can swap those keys and forge a token CredProx then exchanges. The
  new `RequireHttpsMetadata` option (default `true`, the ASP.NET Core JwtBearer posture)
  governs both fetches. **Breaking precisely:** an http `JwksUri` configuration worked
  before and now fails at startup unless it opts out, naming the option; an http
  `Authority` configuration already failed every request at runtime, and now fails at
  startup with that same clear message — or works, with the opt-out. Runtime fetches
  fail closed the same way, including for a template-expanded http URL. **Migration:**
  set `"RequireHttpsMetadata": false` on that credential to keep a private-network http
  IdP working — you accept that an attacker on the network
  path can choose the keys that validate your inbound tokens, so only do it on segments
  you control. The metadata fetch also now rides the credential's per-connection egress
  client, like JWKS and token-endpoint calls. Option is additive; no API break. The
  direct JWKS cache is keyed by posture, so an opted-out credential's http-fetched keys
  can never be served to a default (https) credential on the same URI.
- **Credential attachment fails closed.** Header credentials are attached through the
  HTTP stack's own header store, which quietly rewrites or refuses some inputs. Three
  shapes of that are now refused up front with a clear error naming the credential,
  before any request leaves the proxy: an **empty value**, which the store silently
  dropped — the request used to go out unauthenticated; a **restricted header name**
  such as `Content-Length`, which used to surface as a raw internal exception at send
  time; and a header name the store **parses** (like `Date` or `Range`), which used to
  store a rewritten form of the credential — the vendor received a corrupted value on a
  request that went out. Attachment now confirms the store kept the credential
  byte-identical, and refuses if it did not.
- **JWT assertion certificate errors have one clear shape.** Signing certificate
  material that cannot be used — corrupt Base-64, unloadable certificate file, wrong
  key type for the configured algorithm — now always fails with the same clear
  "could not be loaded" error naming the certificate, instead of some malformed shapes
  surfacing a raw framework decoding exception to the caller.

### Added

- **Consumer compatibility guide and script** (`docs/consumer-compatibility.md`,
  `scripts/consumer-compat.sh`): what a consuming app can expect from CredProx packages —
  supported target frameworks, the exact refusal an unsupported framework gets,
  dependency-drift behaviour, container publish, and the trimming/AOT posture — plus a
  repeatable script that builds fresh consumer projects against the published packages
  and reports each result.

## [0.8.2] - 2026-11-07

### Added

- **Vendor config snippets** (`docs/vendors/`): complete, test-pinned `CredProx:`
  configuration blocks per vendor — ADP, Workday, Salesforce, ServiceNow, GitHub Apps,
  Microsoft Graph, Spotify. Every block is extracted by a test and bound through the
  real fail-closed startup path (a misspelled key fails CI); vendor facts are
  sample-traceable, cited to public vendor docs, or marked `UNVERIFIED:`.
- **Azure Container Apps sample** (`samples/AzureContainerApps`): the round-2 live
  validation host — proxy, independent verifiers, and the in-cluster battery in one
  image, internal-ingress only; runs and findings in `docs/live-validation-report.md`
  (round-2 section), including the managed-identity and ACR-pull identity recipes.

### Changed

- Key Vault rotation timing is now stated plainly in the add-on docs: a rotated
  `secret:` value reaches what a running proxy signs at the next credential **mint** —
  staleness is bounded by token lifetime × refresh fraction (default `0.8`), **not** by
  the provider's `ReloadInterval`. A 59-minute token caps rotation staleness near
  ~47 minutes even with 30-second polling.
- **Library code is unchanged from 0.8.1** — no public API additions, removals or
  behaviour changes; this release re-versions identical sources with docs and samples.
- The public repository history was collapsed to a single commit and the old version
  tags removed (maintainer decision): source links for 0.8.1 and earlier resolve only while
  the host retains the unreferenced commits — they are unsupported-by-construction, so
  **0.8.2 is the supported version** for stepping into source.

## [0.8.1] - 2026-11-04

### Changed

- Same code and API as 0.8.0. Republished because the public repository history was
  rewritten to remove an internal hostname; 0.8.0's source links point at a commit that
  no longer exists, so use 0.8.1.

## [0.8.0] - 2026-11-04

### Removed

- **Breaking (experimental surface): the Entra on-behalf-of exchange mode** (M27,
  ADR-0002, maintainer decision 2026-11-03): `TokenExchangeMode.EntraObo` is removed and
  `TokenExchange` speaks RFC 8693 only. The `Mode` property stays — existing
  `Mode: Rfc8693` config binds unchanged — and a config still naming the removed mode
  **fails loudly at startup binding**, never degrading to a silent RFC 8693 call. If
  you depended on the Entra OBO profile, implement a custom `ICredentialProvider`
  posting `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with `assertion`
  and `requested_token_use=on_behalf_of`; the inbound-validation and per-user-cache
  patterns in `TokenExchangeProvider` apply unchanged. No other Azure feature changed.

## [0.7.1] - 2026-10-30

### Changed

- **GitHub public pivot ships in package metadata (M25 — no functional change):**
  sources are byte-identical to `0.7.0`; this release exists so the published packages
  carry the new canonical home — repository, project and release-notes URLs point at
  `https://github.com/GravLabs/cred-prox`, and the symbol packages embed GitHub
  SourceLink (`0.7.0` as published keeps its historical metadata; published packages are
  immutable).
- **`PackageValidation` baseline rotated to `0.7.0`** (ADR-0001 rotation procedure):
  the four published `0.7.0` packages are the committed baselines, so every pack
  compares the public surface against the published `0.7.0` bytes with no feed access.
  No public API or behaviour change; the package registry scope is unchanged
  (see PUBLISHING.md).

### Known issues

- **Symbol packages embed local build paths (found post-publish):** stepping through
  CredProx `0.7.1` with symbols shows the release machine's build paths instead of the
  normalised `/_/` CI-mapped paths (GitHub SourceLink URLs are present and unaffected).
  No functional or security impact; the published packages are immutable, and the next
  release packs with the corrected procedure (see PUBLISHING.md).

## [0.7.0] - 2026-10-21

### Added

- **Session-cookie login** (plan §8.1, M23): `LoginExchangeOptions` gains `Location`
  (`Header` default, or `Cookie`) and `Name` — in cookie mode the credential is replayed
  as a single `Cookie: <name>=<value>` header instead of an Authorization header, with the
  cookie name defaulting to `ResponseField` (the cookie the login returned). Cookie
  placement **replaces the whole `Cookie` header, never merges**: a caller-supplied
  `Cookie` never rides along to the vendor next to the session. Values containing `;`,
  CR, LF or NUL are refused (no cookie smuggling or request splitting), and since M24
  so are values outside ASCII — request headers travel as Latin-1 bytes, so a non-ASCII
  cookie value could not reach the vendor faithfully and is refused rather than
  silently maimed. Also refused: `Query` placement and `AttachPrefix` with
  `Location: Cookie`, and a cookie config must
  name its cookie (`Name` or `ResponseField`) with a valid RFC 6265 name. Extraction and
  placement are independent — `Response: Cookie` pairs with any placement, and
  `Location: Cookie` works with a token extracted from body, JSON path or header — and
  the cache, per-partition secrets, refresh-on-401, response scrubbing (§8.2) and audit
  apply to cookie credentials unchanged. Example E16 `samples/SessionCookie` is the
  generic successor to the original Cayuse demo: form login → `Set-Cookie`, per-
  environment accounts and secrets via `{partition}` behind a strict `X-API-Env`
  allow-list (the F6 host-swap bug class answers `400 credprox.partition_not_allowed`),
  a server-side session expiry refreshed through the 401 without the caller noticing,
  and the session scrubbed out of the stub's echo field.
  **Note:** `LoginExchangeOptions.Name` on the concrete options type is now nullable and
  unset by default; the effective attachment name — `Authorization` in header mode, the
  response cookie's name in cookie mode — is resolved through the attachment interface.
- **Vendor error normalisation** (plan §8.5, M24): a vendor's `4xx`/`5xx` text-like
  error body is rewritten into a uniform RFC 7807 `application/problem+json` document,
  on by default — the caller speaks one error dialect for vendor failures and the
  proxy's own failures alike. The vendor's status is preserved verbatim (normalisation
  reframes, it never re-decides) and the rewrite is lossless: the vendor's payload rides
  along as the `vendor_detail` extension member — parsed JSON when it parses, raw text
  otherwise — beside `vendor_content_type`, under the uniform
  `extensions.code: credprox.vendor_error`. The document's `type` identifies the origin:
  vendor rewrites carry `urn:credprox:errors:vendor`, and every problem the proxy itself
  produces now carries `urn:credprox:errors:proxy` (a new `type` member on proxy problem
  bodies, additive). The rewriter runs on already-scrubbed bytes — it is registered after
  the §8.2 scrubber in the same `ShapeResponse` stage, whose ordering the pipeline keeps
  stable — so a credential a vendor reflects inside its error page reaches
  `vendor_detail` only as `[redacted]`. Opt-outs: `CredProx:Errors:Enabled=false`
  globally, and route metadata `"CredProx.ErrorNormalisation": "off"` per route. Limits:
  only bodies up to `CredProx:Errors:MaxNormalisedBodyBytes` (default 8192) are
  normalised — the cap covers the buffered compressed bytes and the decoded form
  (a gzip bomb cannot decode past it into the document) — and a larger body is forwarded
  **byte-identical, never truncated**, with a warning. `HEAD` responses,
  `text/event-stream`, non-text or unknown content types, bodies whose declared charset
  is not UTF-8/US-ASCII (never re-encoded: a Latin-1 or UTF-16 body would arrive
  corrupted in the embed, so its exact bytes flow instead), and undecodable or chained
  content encodings likewise flow byte-identical; the replacement carries the document's
  exact `Content-Length`, and vendor response-level headers (`Retry-After` and friends)
  survive untouched. Example E16 shows both postures: `/crm/...` normalises the vendor's
  `SKU_NOT_FOUND` 404, the opted-out `/crm-raw/...` route forwards it as written.
  **Behaviour change:** callers that previously parsed the vendor's own error bodies
  from a CredProx endpoint now receive problem documents — pin those routes with
  `"CredProx.ErrorNormalisation": "off"` or set `CredProx:Errors:Enabled=false`.

## [0.6.0] - 2026-10-20

### Added

- **Kill switch** (plan §8.4): `CredProx:KillSwitch` takes a vendor or a caller out of
  service by configuration alone — `Clusters` and `Callers` list the ids (case-insensitive,
  free-form names matched against the YARP cluster id and the caller id). A request hitting
  a disabled cluster answers `503 credprox.vendor_disabled`, a disabled caller
  `503 credprox.caller_disabled` — at the new `Stage.ApplyKillSwitch`, right after caller
  authentication and before partition resolution, credential attachment and forwarding, so
  a killed request never spends a token or touches the upstream (§3.4). The key of a
  disabled caller must still validate first: the switch removes a caller from service, it
  is never an anonymous bypass. The lists reload live (a failed reload keeps the previous
  switch state guarding), and the section is fail-closed like every other — a misspelled
  key, a map-shaped entry (`Clusters:acme = true`), a single value instead of a list or a
  blank id all refuse startup and reload, because an unarmed kill switch reads exactly like
  a vendor that was never disabled. Meter: `credprox.killswitch.rejections` tagged
  `credprox.kind` (`caller`/`cluster`) + the disabled id.
- **Consent-required signalling** (plan §8.3, M19): a credential provider that knows the
  end user has not yet authorized the application throws the new `CredProx.Abstractions`
  `ConsentRequiredException(authorizeUrl, message)`. The credential attach feature turns it
  into `401 credprox.consent_required` (`application/problem+json`) carrying the URL as the
  problem's `authorize_url` extension member, and does not forward — instead of the generic
  `502 credprox.credential_unavailable` every provider exception used to get. The member is
  included only for an absolute http(s) URL without embedded credentials; a relative
  reference, a non-browser scheme such as `javascript:`, or userinfo is dropped from the
  response (the consent problem lands either way). On the refresh-on-401 path a consent
  signal cannot rewrite the response: the upstream's own 401 is returned untouched and no
  retry is attempted. `samples/CustomPlugin` shows a plugin raising it from a vendor answer.
- **Response secret scrubbing** (plan §8.2, M20): when the upstream reflects back a
  credential the pipeline injected — an error page echoing the request, an echo endpoint,
  a stack trace — the caller now receives `[redacted]` in its place, never the value.
  Response headers and text-like bodies (`text/*`, JSON/XML/JavaScript shapes, form posts,
  YAML) are scanned; gzip/deflate/br bodies of those types are transparently decoded,
  scrubbed and forwarded decompressed, and the URL-encoded form of a query-placement
  credential is covered too. The scan engages only when the request actually injected a
  value, so every other response — binary, unknown, or credential-free — flows through
  byte-identical. On by default; opt out globally with `CredProx:Scrubbing:Enabled=false`.
  `text/event-stream` responses scrub **per event**: each event is checked and flushed
  as it completes, so streaming clients keep receiving events as the provider writes
  them instead of waiting behind the matcher's look-ahead. Four documented residues:
  bodies of non-text content types are not scanned; a content encoding without a
  streaming decompressor in .NET (zstd) is warned about and forwarded untouched; the
  matcher matches UTF-8 bytes, so a body in a non-UTF-8 character set carries the value
  through; and a secret split across an SSE event boundary is not caught — each event is
  matched on its own bytes. Scrubbing can change the body length, so a scrubbed response drops
  the upstream `Content-Length` and the proxy re-frames it — clients see the scrubbed
  length or chunked framing, never a stale one.
- **The response direction of the plugin model is live** (§3.1, §3.5):
  `CredProx.Abstractions.IResponseFeature` — advertised since 0.3 but never dispatched —
  now runs, stage-ordered at the new `Stage.ShapeResponse`, at the end of the outbound
  pipeline before any byte of the upstream response is copied to the caller. The built-in
  scrubber is the first feature on it; a registered plugin runs on the same contract. A
  failing response feature is fail-closed: the raw upstream bytes are never forwarded over
  its failure.
- Example E15 `samples/AgentEgress`: the AI agent egress shape (plan §8.3) — an MCP
  server / agent runtime calls a Salesforce-shaped vendor through CredProx holding only
  its own caller API key. Per-agent operation allow-lists are the tool boundaries (the
  CRM agent reads, the support agent opens cases, neither can do the other's job);
  the Salesforce `OAuthClientCredentials` + `FormPost` client auth is pure config; two
  agents share one credential whose cached session token serves both (an issuance counter
  proves it); and the response scrubber removes the session token the stub's
  `debug_authorization` field echoes back. The README carries the production MCP
  topology and how to point it at a real org. No library changes.

### Changed

- **Breaking (config): unknown keys under the remaining `CredProx` sections now refuse
  startup** (plan §3.3, M17). `CredProx:Destinations` and `CredProx:Connections` also refuse
  a config reload (the previous registry keeps serving), naming the destination/connection
  and the key; `CredProx:Audit`, `CredProx:Health`, `CredProx:Throttling` and
  `CredProx:Resilience` fail startup eagerly; and at the `CredProx` root an unknown key or a
  misspelled section name (`Throteling`, `Credentails`) fails startup instead of silently
  disabling the feature. Entries of the per-cluster dictionaries are validated against their
  cluster options type (cluster names stay free-form). Previously all of these were dropped
  by the configuration binder without a word. Fix misspelled keys before upgrading: a
  destination takes `Template`, `Partition`, `Allowed`, `StripHeader`; a connection takes
  `ClientCertificate` and `ClientCertificatePassword`.
- **Breaking (config): entries of CredProx lists must now be indexed** (plan §3.3, M18).
  The configuration binder reads list elements by index and ignores every other child key,
  so an entry like `CredProx:Destinations:acme:Allowed:oops = prod` configured nothing in
  silence; it now refuses startup with an error showing the index shape
  (`Allowed:0`, `Allowed:1`, …). A nested block under an index (`Allowed:0:Id = prod`) is
  rejected for the same reason. Well-formed configs are unaffected.

## [0.5.0] - 2026-10-19

### Changed

- **Breaking (config): unknown keys under `CredProx:Callers` or `CredProx:CallerAuth` now
  refuse startup** (and a config reload is refused, keeping the previous callers serving)
  with an error naming the caller and the key. Previously they were silently ignored — and
  a typo in an allow-list entry (`PathPatterns` for `Paths`) admitted that caller to
  **every** route. Fix any misspelled keys before upgrading: caller-level keys are `Keys`
  and `Operations`; key entries take `KeyId`, `KeyHash`, `ExpiresAt`; operation entries
  take `Route`, `Methods`, `Paths`; `CallerAuth` takes `HeaderName`.
- **Breaking (config): unknown keys under `CredProx:Credentials` now refuse startup** (and a
  config reload is refused, keeping the previous registry serving) with an error naming the
  credential and the key. Previously the binder silently ignored them — a misspelled optional
  field (`Scopee` for `Scope`) bound to nothing and the credential ran without the setting it
  was meant to have. The allowed keys are the credential type's options properties — derived
  by reflection, so a plugin credential declares its own keys simply by having them on its
  options type — plus `Type` and `Preset`; nested blocks (`Partition`, `Basic`, `Form`, …)
  are checked level by level, and a nested block under a single-value key (a `Partition`
  shape written under `Scope`) is rejected too. Validation runs on the effective post-preset config, so a typo
  inside a host preset is caught exactly like one the host wrote. Migration note: a variant
  config that layered `null` over another type's fields to "clear" them (the pattern
  `samples/MicrosoftGraph` used before its M16 rework) now fails — declare each variant's
  credential with only the keys its active `Type` owns.

### Added

- **Per-caller request budgets** (plan §3.7): a caller may declare
  `CredProx:Callers:<id>:Limits` with `PermitsPerInterval` + `Interval` and an optional
  `Clusters:<clusterId>` override (unset override fields inherit the caller default;
  `PermitsPerInterval: 0` disables the budget for that cluster). One fixed window per
  caller × cluster, in-memory, keyed by caller id — key rotation and (for JWT callers)
  per-user tokens share the caller's budget. Over budget answers
  `429 credprox.caller_throttled` with `Retry-After` (seconds to window reset), distinct
  from the cluster limiter's `429 credprox.throttled`; the budget runs at the new
  `Stage.ApplyCallerBudget` (after destination resolution, before credential attach), so
  a rejected call never spends a provider permit or a token. Meter:
  `credprox.caller_throttle.rejections` tagged `credprox.caller` + `credprox.cluster`.
  Unknown keys under `Limits` refuse startup like the rest of `Callers` (M14a) — a typo
  in a limit never silently means unlimited. Single-instance scope: windows reset on
  restart and when a reload changes that caller's limits. **Binary note:** the new
  optional parameters on `CallerDefinition`'s constructor and on
  `CredProxRequestState.AbortAsync` are source-compatible but replace the previous
  signatures at the binary level — recompile against 0.5.0 rather than swapping the DLL.
- Example E13 `samples/AiGateway` now shows per-caller budgets: a third caller
  `batch-app` declares 2 requests/minute; its third call answers
  `429 credprox.caller_throttled` with `Retry-After` while the other callers keep their
  full budget.
- **`TokenExchange` credential type** (plan §3.6): the caller's inbound user token is
  validated by CredProx (signature, issuer, **audience** — mandatory, lifetime) through
  OIDC discovery or an explicit JWKS, then exchanged at the configured endpoint in
  `Rfc8693` mode (`subject_token`/`subject_token_type`, RFC 8693 `audience` parameter) or
  `EntraObo` mode (`assertion` + `requested_token_use=on_behalf_of`). The exchanged token
  is cached **per user** (`(credential, partition + subject)`) and attached to the
  request; the inbound token is never cached, logged or forwarded. A missing inbound
  token answers `401 credprox.inbound_token_missing`, a rejected one
  `401 credprox.inbound_token_invalid` (failure kind only, never the token), an exchange
  failure `502 credprox.credential_unavailable`. Supporting public API:
  `CredentialRequestContext` gains `InboundToken` (populated only for providers whose
  options implement the new `IRequiresInboundToken` marker) and `CachePartition` (the
  provider's effective per-user key, so refresh-on-401 invalidates exactly that entry);
  `CredProx.Abstractions` gains the sealed `InboundTokenRejectedException`. The core now
  depends on `Microsoft.IdentityModel.Protocols.OpenIdConnect` for inbound validation.
- Example E14 `samples/TokenExchange`: the whole flow against real Keycloak 26.2
  (standard token exchange) — two users each get their own exchanged downstream token, a
  forged inbound token dies at validation with no exchange attempted, the caller key is
  still required, and the downstream's audience check proves the inbound token never
  reaches it.
- Example E13 `samples/AiGateway`: the AI provider gateway — internal apps authenticate
  with their own caller API keys, CredProx injects the real provider key (`StaticKey`
  header), enforces per-caller operation allow-lists (a chat-only caller cannot reach
  files/admin endpoints), throttles the provider cluster, and audits every call. SSE
  streaming passthrough is proven by an in-process provider stub that flushes two events
  400 ms apart. No library changes.

## [0.4.0] - 2026-10-17

### Changed

- **Breaking: the library ships no built-in vendor presets.** The six presets
  (`spotify`, `microsoft-graph`, `github-app`, `keycloak`, `adp`, `cayuse`) are removed.
  Every vendor's full setup now lives in its own isolated sample as plain config:
  `samples/Spotify`, `samples/MicrosoftGraph`, `samples/GitHubApp`, `samples/OAuthKeycloak`,
  `samples/ADP` and `samples/LoginExchange`. A config that still names a removed preset
  fails at startup with an error naming it and pointing at the matching sample.
  **Migration:** copy the credential config from the matching sample's `appsettings.json`
  into your `CredProx:Credentials:<name>` section — the values are exactly what the preset
  used to supply, and behaviour is unchanged.
- The preset **mechanism** stays: user-defined presets (`CredProx:Presets:<name>` in config
  or a custom `IPresetSource`) still layer a JSON fragment beneath host configuration,
  field by field, with preset-introduced `secret:` references validated at startup.
  Packaging a vendor's fixed facts as a preset is now a host/community choice, not
  something the library ships.
- Examples: E6 is now `samples/ADP` (ADP's OAuth client credentials + mTLS shape, split out
  of the deleted `HrIntegrations` sample); new E12 `samples/LoginExchange` demonstrates the
  vendor-neutral login exchange with `{partition}` per-environment partitions and the
  partition allow-list.

## [0.3.0] - 2026-10-16

Finalising release: benchmarks, package quality (SourceLink, deterministic build,
symbols, package READMEs, PackageValidation baseline), examples verified against the
packed `.nupkg` files, and the plan's §9 decisions closed out. Published to the
internal registry (main + tag); nuget.org postponed per plan §9.

## [0.3.0-preview.3] - 2026-10-15

Milestones M8–M10 (plan §7): resilience, signing credential types, presets, and the
plugin toolkit.

### Added

- Outbound **throttling** (rate limiting with `Retry-After` honouring) and the
  **resilience adapter**: per-cluster retry, circuit breaker and timeout pipelines
  composed around the YARP HttpClient (`credprox.*` failure statuses, e.g. `503
  credprox.circuit_open`, `504 credprox.upstream_timeout`).
- **`JwtAssertion` credential type** (RFC 7523 client-assertion flow — GitHub App
  installation tokens via the `github-app` preset) and **`Hmac` credential type** with
  canonical-string configuration and body buffering limits.
- **Vendor presets**: a preset is a JSON fragment of fixed vendor facts layered beneath
  host configuration (every host field wins, field by field). Six built-ins: `spotify`,
  `microsoft-graph`, `github-app`, `keycloak`, `adp`, `cayuse`; custom sources via
  `IPresetSource`. Preset-introduced `secret:` references are validated at startup like
  the host's own.
- **`CredProx.Testing` package**: `FakeUpstream`, `FakeTokenServer`, `CapturedLogSink`
  and conformance suites so credential-type plugins prove the same secret-hygiene and
  refresh behaviour as the built-ins.
- Examples: E8 `GitHubApp`, E9 `HmacSigning`, E10 `CustomPlugin` (~50-line credential
  type, conformance-tested), E11 `Operations` (throttling, vendor pause, breaker,
  health under load).

## [0.3.0-preview.2] - 2026-10-14

Milestones M6–M7: caller identity and observability.

### Added

- **Caller authentication**: inbound API keys (constant-time comparison), per-caller
  credentials mapped to vendor accounts, and fail-closed operation allow-lists
  (method/path/route).
- **Credential health probes** and the **audit log**: every credential use audited with
  redaction of secret values, pluggable `IAuditSink`s.
- Example E7 `PerCallerCredentials` (two callers, one route, different vendor accounts;
  read-only caller blocked from POST; audit records).

## [0.3.0-preview.1] - 2026-10-14

Milestones M1–M5: the core library.

### Added

- `CredProx.Abstractions`: the plugin contract — credential providers, pipeline/request/
  response/connection features, secret sources, token cache, partition sources, stages.
- **Token cache** with per-credential/per-partition scoping, single-flight refresh,
  early refresh and negative caching; **secret sources** with per-credential scoping and
  startup validation.
- Built-in credential types: `OAuthClientCredentials`, `LoginExchange`, `StaticKey`,
  `TokenCredential`; refresh-on-401.
- **Destinations** (static and templated with fail-closed allow-lists), **connections**
  with client-certificate configuration and reload, mTLS per cluster.
- Configuration-only vendor integration: credentials, destinations, connections and
  callers bind from `appsettings`/environment with live reload and reload-time
  validation (a bad reload is refused; the previous configuration keeps serving).
- Container E2E tests (Keycloak OAuth, nginx mTLS) and examples E1–E6
  (`QuickStart`, `OAuthKeycloak`, `MutualTls`, `Spotify`, `MicrosoftGraph`,
  `HrIntegrations`).

# Production checklist

This page tells an operator what CredProx does at startup, on reload and per request, and
which settings you must choose before you deploy it. Every option, configuration key,
meter and method named here exists in the code; a build check fails if one disappears.

The machine, network, identity and container around the host are covered in
[Secure hosting](secure-hosting.md). Related pages:

- [Credential rotation](operations/credential-rotation.md): rotating secrets,
  certificates and caller keys.
- [Metrics](operations/metrics.md): every instrument and tag.
- [Observability](operations/observability.md): overhead, refusals, reloads, redactions,
  tracing and the charts that matter.
- [Upgrading](upgrading.md): what to change between versions.
- [Configuration reference](reference/configuration.md): every key, type and default.

## 1. Hosting

- **TLS at the edge, validation in the library.** A destination `Template` must be an
  absolute `http` or `https` address; anything else stops startup. The token-exchange
  and caller-token validators default to `RequireHttpsMetadata = true` and refuse a
  plain-http `Authority` or `JwksUri`. The opt-out exists for loopback test hosts only
  ([ADR-0003](adr/0003-token-exchange-require-https-metadata.md)).
- **Forwarded headers are the host's job.** CredProx does not call
  `UseForwardedHeaders` and reads no forwarded-header options. If TLS ends at an ingress
  or sidecar, add the ASP.NET Core forwarded-headers middleware in `Program.cs` and
  trust only that edge. See [TLS and forwarded headers](secure-hosting.md#tls-and-forwarded-headers).
- **Kestrel limits are host settings.** CredProx sets no Kestrel or transport options.
  Set them on the host: `MinDataRate` ends a slow client, `MaxConcurrentConnections` and
  the HTTP/2 `MaxStreams` cap the width, and `MaxRequestBodySize` caps the size. No
  library setting replaces these.
- **What CredProx bounds per request.** The pipeline streams and scrubs bodies in rented
  buffers, so memory does not grow with body size. The bounds that do apply:

  | Bound | Default | What it limits |
  |---|---|---|
  | `CredProx:Errors:MaxNormalisedBodyBytes` | 8192 | The vendor error body read for normalisation. |
  | `MaxBodyBytes` on an HMAC credential with `BufferBody` | 1 MiB | The buffered body; larger bodies are refused. |
  | `Limits:MaxHeldInbound` on a caller | the larger of 256 and the caller's per-window budget | Requests one caller holds open at once. |
  | `CredProx:Throttling:MaxPauseWaiters` | 256 | Callers waiting out a vendor `429` pause. |
  | `CredProx:MaxAggregateBodyBytes` | 256 MiB | Request bytes in flight across the instance. |
  | `CredProx:Throttling` `MaxConcurrency` and `QueueLimit` | off and 20 | Outbound dispatch per cluster. |

  An overrun returns the usual problem response and logs one line. `0` turns a bound
  off.
- **Azure Container Apps.** `samples/AzureContainerApps` is the reference shape. It reads
  `KeyVault__Uri` from the environment, sets an explicit 30-second `ReloadInterval` on
  the stock Key Vault provider, maps `MapHealthChecks("/health")` and requires caller keys
  on every route. The provider's own default never polls, so without `ReloadInterval` a
  rotated secret waits for a restart.
- **Key Vault poll failures are silent.** The Key Vault configuration provider logs
  nothing when the vault becomes unreachable after startup. It keeps serving the last
  values. The only sign is a rotation that never lands, so alert on staleness.

## 2. Secrets

- Secrets come from Azure Key Vault, environment variables
  (`CredProx__Secrets__<name>`) or a key-per-file mount (`AddKeyPerFile`, as in
  `samples/ADP` and `samples/MutualTls`). Never commit them in an appsettings file.
  Configuration refers to them with `secret:<name>`, which reads
  `CredProx:Secrets:<name>`.
- In Key Vault the secret name is the configuration key with `--` as the separator: the
  secret `CredProx--Secrets--<name>` becomes `CredProx:Secrets:<name>`.
- A connection under `CredProx:Connections:<name>` reads two keys:
  `ClientCertificate` and `ClientCertificatePassword`. Either may be a `secret:`
  reference. A value that starts with `-----BEGIN` is read as PEM; anything else as a
  base64 PFX. A passwordless base64 PFX is the format of a Key Vault certificate's
  backing secret. On Windows, a PEM client certificate's key is held in the user's key
  store while the connection's certificate is loaded, because SChannel needs a key it
  can reach through the store for the handshake.
- Caller keys live in `CredProx:Callers:<id>:Keys`. Each entry has a `KeyId`, a
  `KeyHash` (`sha256:<64 hex>` or a `secret:` reference) and an optional `ExpiresAt`.
  The plaintext key never enters configuration, and hashes are compared in constant
  time (`samples/CallerApiKey`).

## 3. Startup validation

- The sections under `CredProx:` are fixed: `Audit`, `CallerAuth`, `CallerToken`,
  `Callers`, `Connections`, `Credentials`, `Destinations`, `Errors`, `Health`,
  `KillSwitch`, `Metering`, `Presets`, `Resilience`, `RouteMetadata`, `Scrubbing`,
  `Secrets` and `Throttling`, plus the root keys `InboundKeyHeader` and
  `MaxAggregateBodyBytes`.
  Any other key under `CredProx:` stops startup. Each section then validates its own
  contents. A credential `Type` whose package is not registered stops startup and names
  the package to add.
- **A typo fails the container at startup.** Nothing is silently ignored. A deploy
  that cannot validate never receives traffic, and the error names the section, key and
  rule. The same checks run on every live reload: a reload that fails validation keeps
  the last good configuration serving.
- `CredProx:Throttling`, `CredProx:Resilience` or `CredProx:Health` without the
  `CredProx.Operations` package stops startup and names the package. So does
  `CredProx:Callers` with no caller authenticator registered. Caller-token validation
  needs the `CredProx.Identity` package.
- `CredProx:Scrubbing:FailClosed=true` with `CredProx:Scrubbing:Enabled=false` stops
  startup: with scrubbing off, nothing is inspected, so nothing could be refused.
- **Route metadata keys are claimed.** A route carrying a `CredProx.`-prefixed metadata
  key that no registered feature claims warns once per key at startup and on every
  reload by default; `CredProx:RouteMetadata:UnknownKeys=Refuse` turns the same message
  into a startup failure and a refused reload. The AI add-on's route keys (usage
  format and model enforcement) are claimed only while `.AddAi()` ran, so production
  hosts that enforce models should set `Refuse`: a route that opts into enforcement on
  a host without the package then fails startup instead of forwarding unchecked.

## 4. Health, metrics and audit

- **Health.** `.AddOperations()` (the `CredProx.Operations` package) registers the
  built-in probes (`TokenObtainableProbe`, `CertificateExpiryProbe`) and a health check
  named **`credprox`** when a `CredProx:Health` section is present. With
  `CredProx:Health:Enabled=false`, neither the probe loop nor the check is registered.
  `CredProx:Health:ProbeInterval` (default 5 minutes) sets the loop period and
  `CredProx:Health:CertWarningDays` (default 30) the certificate warning. A probe that
  has not answered within `CredProx:Health:ProbeTimeout` (default 10 seconds) is
  reported Unhealthy, so a hanging token endpoint cannot freeze `/health`. How to wire
  liveness and readiness: [Protecting the health and metrics
  endpoints](secure-hosting.md#protecting-the-health-and-metrics-endpoints).
- **Metrics.** The meter is named **`CredProx`** (version 0.1.0). Its instruments:
  `credprox.token.cache` (hit or miss), `credprox.token.fetches` (success or failure),
  `credprox.token.fetch.duration` (seconds), `credprox.caller_throttle.rejections`,
  `credprox.killswitch.rejections`, `credprox.throttle.rejected`,
  `credprox.throttle.paused`, `credprox.resilience.retried`,
  `credprox.resilience.circuit_opened`, `credprox.certificate.days_to_expiry` and
  `credprox.health.status`. The activity source `CredProx` emits `token.fetch` spans. A
  `CredProx:Metering` section adds `credprox.requests`, `credprox.request.bytes`,
  `credprox.response.bytes` and the two `credprox.usage.*` token counters. Tags and
  units: [Metrics](operations/metrics.md).
- **Audit.** A `CredProx:Audit` section turns the audit log on; the core entry
  `services.AddCredProx(builder.Configuration)` needs no extra call. It writes one record
  per request CredProx processes to the logger category **`CredProx.Audit`** at
  `Information`. The record holds the caller, route, vendor, status, latency, bytes and
  credential name, never a secret value. `CredProx:Audit:SinkTimeout` (default
  5 seconds) bounds a slow sink. `RedactHeaders` and `RedactJsonFields` add to the
  built-in sensitive sets, and `IncludeHeaders` captures chosen request headers. To send
  audit records elsewhere, register an `IAuditSink`.

## 5. The kill switch

- `CredProx:KillSwitch` has two keys, both lists of ids: `Clusters` and `Callers`. A
  disabled caller gets **503 `credprox.caller_disabled`**. A disabled cluster gets
  **503 `credprox.vendor_disabled`**, on anonymous routes too. The caller check runs
  first, so the caller gets the more specific code. No vendor call is made.
- The switch reloads with configuration. Removing an id re-admits it without a restart.
  A malformed edit (a misspelled key, a blank id, a value instead of a list) is refused
  at startup and on reload, and the previous switch keeps serving.
- Every refusal increments `credprox.killswitch.rejections`, tagged with `credprox.kind`
  (`caller` or `cluster`) and the id. The kill switch is core policy and cannot be
  turned off.

## 6. Scrubbing and error normalisation

Both are on by default.

- **Response scrubbing** (`CredProx:Scrubbing:Enabled`, default `true`) removes the
  credentials CredProx injected from vendor responses before they reach the caller.
- **Error normalisation** (`CredProx:Errors:Enabled`, default `true`) replaces vendor
  error bodies with CredProx problem responses. It reads at most
  `CredProx:Errors:MaxNormalisedBodyBytes` of a body and refuses larger ones instead of
  buffering them.
- Keep both on, or turn both off knowingly. With scrubbing off and normalisation on,
  unscrubbed vendor bytes can reach the `vendor_detail` field of a normalised error
  ([ADR-0006](adr/0006-replace-or-turn-off-a-built-in.md)).
- One route can opt out of normalisation with the YARP metadata
  `CredProx.ErrorNormalisation` set to `off` (case-insensitive). That route forwards
  vendor error bodies unchanged. Any other value, including a misspelling, normalises.
- These two settings are the only ones that turn a pipeline protection off. Header
  hygiene, credential attach, the operation allow-list, the kill switch and
  refresh-on-401 cannot be turned off or replaced (ADR-0006).

### What scrubbing can inspect

- Scrubbing reads text-like bodies. It forwards these unchanged and logs one warning per
  route and class:
  - a non-text media type, such as `application/octet-stream`, or no media type;
  - an unknown or chained `Content-Encoding`;
  - a declared charset the matcher cannot read: the `utf-16` and `utf-32` family,
    stateful charsets such as `iso-2022-jp`, and unknown names.
- On a route that attaches a credential, with scrubbing on, the caller cannot ask for
  these classes. Before forwarding, CredProx narrows the caller's request headers:
  - `Accept-Encoding` keeps only `gzip`, `x-gzip`, `deflate`, `br` and `identity`, and
    becomes `identity` when nothing else is left;
  - `Accept-Charset` keeps only the readable charsets below, and becomes `utf-8` when
    nothing else is left;
  - `Range` and `If-Range` are removed, because a partial response can cut a credential
    in two and pieces fetched one by one rebuild it. The upstream answers with the whole
    body, which HTTP allows for any range request.

  An absent header stays absent, so a vendor that picks an unreadable encoding or charset
  on its own is still forwarded with the warning. `Accept` is not narrowed: it chooses the
  API's representation, and narrowing it would break binary downloads. A caller can
  therefore still ask for a non-text media type the vendor offers, and such a body is
  forwarded unread. Turn on fail-closed mode where that matters.
- The readable charsets are `utf-8`/`utf8`, `us-ascii`/`ascii`, `iso-8859-1` to
  `iso-8859-11`, `iso-8859-13` to `iso-8859-16`, and `windows-1250` to `windows-1258`,
  matched by exact name. Aliases such as `latin1` and `cp1252` are not on the list: in
  the default mode their bytes are searched as they are, which finds a plain ASCII echo
  but is not guaranteed. Declare the canonical name.
- The check uses the **declared** charset, not the bytes. A response that misreports its
  charset is not detected.
- The matcher compares UTF-8 bytes. A secret with non-ASCII characters is matched only
  in its UTF-8 form. In an event stream, an echo split across two events is not matched.
- The matcher also reads through the escaping an encoder applies: JSON escapes
  (`\u002b`, `\/`) in JSON bodies and in event-stream events, and character references
  (`&#43;`, `&#x2B;`, `&plus;`) in HTML and XML bodies. A reference is read only with its
  closing `;`, which is how encoders write it.
- Header and trailer **values** are scrubbed. Their **names** are not.
- **Fail-closed mode.** `CredProx:Scrubbing:FailClosed=true` (default `false`) refuses
  the responses above instead of forwarding them. The caller gets a
  `credprox.response_uninspectable` problem response: `502` for a refused 2xx or 3xx, the
  vendor's status for a 4xx or 5xx. A response with no body (empty, `HEAD`, or a bodiless
  redirect) is never refused, so redirects keep working. A declared non-zero
  `Content-Length` counts as a body, except on `HEAD`. Each refusal logs one warning that
  names the class and the route. Turn it on when an echoed credential in an unread body
  is the worse outcome.

### Connection upgrades

WebSocket and other connection upgrades pass through the proxy like any other
request: caller authentication, the operation allow-list, the credential attach and
the header hygiene all run on the upgrade request, and the vendor sees the
credential on it. The upgrade is recognised on every wire shape the framework
reports: the HTTP/1.1 `Connection: Upgrade` handshake, the HTTP/2 and HTTP/3
extended CONNECT (RFC 8441 and its HTTP/3 successor), and any CONNECT at all —
the refusal below applies to all of them. Once the `101` (or the extended
CONNECT's 2xx) lands the socket is a tunnel, and the features that work on
bodies stop seeing anything:

- **Scrubbing** cannot redact frames. With `CredProx:Scrubbing:Enabled` the proxy
  refuses the upgrade with `403` and `credprox.upgrade_refused` rather than
  silently leaving the frames unredacted (ADR 0011). Turn scrubbing off for a host
  that must carry WebSockets.
- **Metering** records nothing for an open socket: the request-side counter sees
  the handshake, the response-side counter writes on completion, and a tunnel that
  never completes writes nothing.
- **Throttling** holds one admission permit for the whole life of the socket, so a
  long-lived WebSocket occupies a slot until it closes.
- **Resilience** does not retry an upgrade, and its per-attempt timeout
  (`CredProx:Resilience:AttemptTimeout`, 30 s by default) cuts an idle socket once
  it elapses; raise it or leave resilience off for hosts that carry long sockets.
- **Per-caller budgets** count the upgrade as one admission, like any request.

The frames themselves are the tunnel's own business: no CredProx feature inspects
or rewrites them.

## 7. Headers and logging

- **Header hygiene.** On every route CredProx removes, before forwarding:
  - the caller-key header (`CredProx:InboundKeyHeader`, default `X-API-Key`);
  - the caller-auth header (`CredProx:CallerAuth:HeaderName`, default `X-CredProx-Key`);
  - the partition header;
  - the caller's own `Authorization` and `Cookie`;
  - the method- and URL-override headers `X-HTTP-Method-Override`, `X-HTTP-Method`,
    `X-Method-Override`, `X-Original-URL` and `X-Rewrite-URL`. The operation allow-list
    authorizes the request line, so an upstream must not run a different method or path
    under the attached credential. A client that relied on an override reaches the
    upstream with its request-line method and path.

  The credential CredProx attaches is added after this step, so it is never removed.
  Other caller headers pass through. A route that must forward the caller's own
  `Authorization` or `Cookie` sets the YARP metadata `CredProx.CallerHeaderStrip` to
  `off` (case-insensitive; any other value strips). The switch does not cover the
  override headers. To remove more headers, use YARP's
  `RequestHeaderRemove` transform.
- **Caller key in a query parameter.** A caller can opt in with
  `CredProx:Callers:{id}:QueryParameterName`. It is off by default and weaker than the
  header, because URLs reach proxy and server logs; ASP.NET Core logs the request line at
  `Information`. Use it only for clients that cannot send headers, such as Power Query's
  `ApiKeyName` credential. The rules:
  - the header wins when both are present;
  - a duplicated parameter is refused;
  - the parameter is removed from the outbound URL;
  - the name must use URL-unreserved characters (`A-Za-z0-9-._~`), checked at startup;
  - across callers, names are tried in ordinal order and the first one present is read;
  - the value never appears in CredProx's own log lines or problem responses.
- **Secrets stay out of logs.** Key material is absent from logs and audit records:
  hashes are never echoed, `secret:` references keep plaintext out of configuration
  dumps, and audit masks the built-in sensitive headers and fields.
- **Recommended log level.** Run production at `Information` or above, and never log the
  full configuration. `Debug` lines from ASP.NET Core and YARP can contain headers and
  URLs. Use the audit record for per-request facts.

## 8. Running several instances

- **Each instance is self-contained.** The token cache (`InMemoryTokenCache`) lives in
  the process. There is no shared cache and no coordination between processes. N
  instances fetch and refresh N copies of each `(credential, partition)` token. Size the
  vendor's token rate limit for N times the single-instance rate.
- **Token lifetime.** `OAuthClientCredentials`, `TokenExchange` and `JwtAssertion` read
  `expires_in` from the token response (the field name is configurable where the type has
  `ExpiresInField`):

  | `expires_in` | Result |
  |---|---|
  | absent or `null` | the credential's `DefaultLifetime` |
  | `0` or an empty string | `DefaultLifetime`, with one warning per credential |
  | negative, `Infinity`, `NaN`, `"1,000"` or any other non-number | rejected with `credprox.credential_unavailable`; nothing is cached |
  | over 24 hours | capped at 24 hours, with one warning per credential |

  The 24-hour cap also applies to `JwtAssertion`'s `ExpiresAtField` and to the
  `TokenCredential` type's `ExpiresOn`. `JwtAssertion` uses a valid `ExpiresAtField`
  before it looks at `expires_in`. `DefaultLifetime` must be positive and is not capped.
- **Refresh timing.** A token refreshes at 80% of its lifetime (`RefreshFraction`) with a
  30-second `Skew`. A failed fetch is remembered for 5 seconds (`NegativeCacheTtl`).
  These settings have no `CredProx:` section; set them in code with
  `services.Configure<TokenCacheOptions>`. Refresh is not jittered: instances that
  started together refresh together. If the vendor rate-limits token requests, stagger
  the starts. A broken credential makes every instance retry within seconds.
- **A 401 refreshes a token at most every 30 seconds.** Refresh-on-401 drops the cached
  token only if it is still the one the rejected request carried, so concurrent 401s on
  one token cause one fetch. After a forced refresh, a 401 on the new token within 30
  seconds goes back to the caller unchanged, with no fetch and no retry. This bounds
  how many token requests callers can cause by provoking 401s.
- **Credential responses are capped at 64 KiB.** Token, login, exchange, discovery and
  key-set responses over 64 KiB are refused with `credprox.credential_unavailable` and
  never buffered whole. Real responses are a few kilobytes.
- **The cache has a size cap.** `TokenCacheOptions.MaxTrackedKeys` (default 10 000)
  caps the tracked `(credential, partition)` entries. Past the cap, entries that hold
  nothing usable (an expired token, an expired failure, an invalidated entry) are
  removed on the next fetch. Entries in use are never removed. `0` turns the cap off.
- **Health probes fetch tokens.** With `CredProx:Health:Enabled` (default `true`),
  `TokenObtainableProbe` obtains tokens on every `CredProx:Health:ProbeInterval` tick
  (default 5 minutes), on every instance.
- **Budgets are per instance.** `CredProx:Throttling` limits are per cluster and per
  instance, never global. Caller budgets (`CredProx:Callers:<callerId>:Limits`, refused
  with `429 credprox.caller_throttled` and `Retry-After`) are per instance too. To give
  a caller 100 requests per second across N replicas, configure 100/N on each.
  `CredProx:Resilience` retry and circuit-breaker state is also per instance.
- **The kill switch lands on each instance separately**, at that instance's next reload.
  It does not cancel requests already forwarded.

## 9. Live reload and the completeness hold

### What reloads

Five areas reload without a restart: `Credentials`, `Callers` (with their keys),
`KillSwitch`, `Destinations` and `Connections`. Each rebuilds when configuration
changes. If the new configuration fails validation, the previous one keeps serving and
CredProx logs one Error per area. The log line names keys and ids only, never values.

While the `Credentials`, `Destinations` or `Connections` area keeps its previous
configuration that way, YARP also keeps its previous route table: a reload that would
load a route naming a `CredProx.Credential`, or a cluster naming a `CredProx.Connection`,
is refused, so a retargeted route or cluster never runs with the previous credentials.
YARP logs the refusal; fix the area's configuration and the next reload applies both.
A section that keeps failing holds the whole reload — including unrelated secret
rotations — until it loads cleanly: while any of the credential, destination or
connection registries has its latest attempt failed, nothing new publishes and the
previous full set keeps serving.

`secret:` values come from a snapshot that is refreshed when a configuration load
completes. A failed load fires no change, so the previous configuration and its secrets
stay in place. A reload that changes nothing — a second file event for the same save,
which Windows raises — does not re-apply the proxy configuration; the registries still
rebind from the reload. A reload that changes the configuration data without changing
the route table — a secret or certificate rotation — does re-apply, so the new
credential reaches new connections.

Everything else is read once at startup: `CredProx:Scrubbing`, `CredProx:Errors`,
`CredProx:Audit`, `CredProx:Health`, `CredProx:Throttling`, `CredProx:Resilience`,
`CredProx:CallerAuth` and `CredProx:CallerToken`. Changing these across a fleet needs a
rolling restart.

### A bad save to a configuration file

When a JSON configuration file fails to load, .NET clears that file's data and fires no
error unless you subscribed to `OnLoadException`. A later reload from any other source
(a Key Vault poll, another file) would then rebuild the configuration without that file,
and its credentials would disappear.

CredProx prevents this with the **completeness hold**:

- It attaches to every file source's `OnLoadException`, keeping and calling any handler
  the host already set, including on chained roots and files added after `AddCredProx`.
- On a failed load it logs one Error naming the file and the error type.
- While the file stays broken, it skips every rebuild and freezes the `secret:`
  snapshot. The last good configuration and its secrets keep serving. It logs one
  Warning for the episode.
- When every file loads cleanly again, it logs one Information line and resumes.
- Setting `context.Ignore = true` in your own handler does not bypass the hold.
  `Ignore` only suppresses the exception; the file's data is already cleared.
- A required file (`optional: false`, `reloadOnChange: true`) that is deleted at runtime
  also holds until it loads again. If the file watcher misses the new copy, CredProx
  reloads that provider once itself. A file with `reloadOnChange: false` never reloads,
  so its deletion does not hold.

**The YARP route table is held too.** `AddCredProx(IReverseProxyBuilder)` wraps the proxy
configuration providers registered before it. While a file is broken, YARP keeps the
last complete route table. When the file loads, YARP reloads once and picks up the
fixed routes. Each episode logs one Information line when the hold starts (with the
number of held routes) and one when it ends. A proxy configuration provider registered
after `AddCredProx` is named at startup as not protected.

**Limits of the hold:**

- Non-file providers are not covered. They keep their data when they fail; the Key
  Vault provider serves its last values through a failed poll.
- A configuration that is not an `IConfigurationRoot` cannot report file failures. The
  hold is inactive there and logs this once at startup.
- Other readers of the same file, such as your own `IOptionsMonitor` bindings, do
  rebuild from the cleared data. Keep host settings that must survive a broken file in
  another file.

### Reloads in containers

A single-file bind mount, or a Kubernetes ConfigMap `subPath` mount, replaces the file
without notifying the .NET file watcher. Reload then never fires, although it works on
a developer machine. Mount the **directory** that holds the file, or set
`DOTNET_USE_POLLING_FILE_WATCHER=1`.

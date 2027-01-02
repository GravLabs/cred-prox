# Configuration reference

This page lists every key CredProx reads from configuration, with its type, default, allowed values and meaning. It is generated from the source code by `build/config-reference.py`, so the types, defaults and limits are the ones the code binds and validates. CI fails when this page differs from the code.

All keys live under the `CredProx` section. The subsections are fixed: `CredProx:Audit`, `CredProx:CallerAuth`, `CredProx:CallerToken`, `CredProx:Callers`, `CredProx:Connections`, `CredProx:Credentials`, `CredProx:Destinations`, `CredProx:Errors`, `CredProx:Health`, `CredProx:KillSwitch`, `CredProx:Metering`, `CredProx:Resilience`, `CredProx:RouteMetadata`, `CredProx:Scrubbing`, `CredProx:Secrets`, `CredProx:Throttling`, plus the root keys in the first table. Any other key under `CredProx` stops startup.

## `CredProx` (root)

Options bound from the CredProx section root.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:MaxAggregateBodyBytes` | long | `256L * 1024 * 1024` | `CredProx:MaxAggregateBodyBytes must be >= 0 (0 disables the aggregate body bound).` | The most measured request bytes in flight across the instance. The per-stream cap bounds one body; this bounds the concurrent ones. The default 256 MiB is far above what a single host measures at once today (per-stream caps are megabytes); 0 disables the bound. |
| `CredProx:InboundKeyHeader` | string | `"X-API-Key"` | — | The inbound caller-key header. Always stripped from the outbound request before forwarding, whatever the route; `ShapeHeaders` hygiene. Set empty to disable stripping. |

## `CredProx:Audit`

Audit options bound from CredProx:Audit. Redaction happens in the core before any sink sees the record, so a sink — built-in or plugin — never receives a value the configuration marks as sensitive.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:Audit:Enabled` | bool | `true` | — | Whether audit records are produced at all. Default `true`; with no sink registered nothing is written either way. |
| `CredProx:Audit:IncludeHeaders` | IList<string> | empty | — | Request header names captured into the record's headers field. Empty (default) captures no headers. A captured header whose name is redacted — by `RedactHeaders` or the built-in sensitive set — appears masked. |
| `CredProx:Audit:RedactHeaders` | IList<string> | empty | — | Additional header names whose captured values are masked (case-insensitive), on top of the built-in sensitive set (authorization, cookie and the configured caller-key headers). Masking is by name only — in captured headers and in captured JSON fields alike — so a secret presented under a name outside the set is recorded as it arrived; list every name that can carry one. |
| `CredProx:Audit:RedactJsonFields` | IList<string> | empty | — | Field names masked at any nesting depth of the record (case-insensitive), on top of the built-in sensitive set (password, secret, token-like and key-like names). Applies to every nested object in the record — the captured headers map today, and any future structured capture. |
| `CredProx:Audit:SinkTimeout` | TimeSpan | `TimeSpan.FromSeconds(5)` | `The audit sink timeout must be positive.` | How long a single sink write may hold the completed request before the core gives up on it (logged, never surfaced to the caller). Default 5 seconds; must be positive. The bound is firm: a hung sink delays nothing the caller waits on (the record is written after the response is on the wire) and never fails it. |

## `CredProx:CallerAuth`

Options for the caller API-key authentication scheme, bound from CredProx:CallerAuth.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:CallerAuth:HeaderName` | string | `"X-CredProx-Key"` | — | The inbound header carrying the caller API key. Always stripped from the outbound request by header hygiene, whatever the route. |

## `CredProx:CallerToken`

Options for caller-token authentication, bound from CredProx:CallerToken. Validation itself is the stock JWT bearer handler — these are the CredProx-side knobs: what to validate against, how old a token may be, and which claims carry the client id and the scopes.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:CallerToken:Authority` | string? | required | — | The OIDC authority that issues caller tokens — for Entra https://login.microsoftonline.com/&lt;tenant-id&gt;/v2.0. Required: its published metadata and JWKS are what validate signatures and issuer. |
| `CredProx:CallerToken:Audience` | string? | required | — | The audience a caller token must carry — the CredProx API's app ID URI or client id. Required: without it a token minted for any API in the tenant would pass. |
| `CredProx:CallerToken:RequireHttpsMetadata` | bool | `true` | — | Whether the authority's OIDC metadata must be fetched over https — true by default, the real-world setting: Entra and every production issuer publish over https and a caller token path that accepts http metadata accepts a forged key set. Set it to false only in an offline environment whose local issuer stub serves plain-http metadata (see a sample's appsettings.Development.json) — and that is enforced not advised: false with any Authority that is not http on a loopback host (localhost, 127.0.0.1,::1) refuses startup naming both keys, so a copied dev setting cannot quietly disable https metadata in production. It reaches the stock handler only: with the registerScheme swap the host's handler owns transport trust the same way it owns Authority and Audience. |
| `CredProx:CallerToken:MaxTokenAge` | TimeSpan? | no default | — | Optional maximum token age, measured from iat. Rejects a token the issuer still considers valid but the operator considers stale — a window shorter than Entra's own lifetime policies. Write it as d.HH:mm:ss; a bare number is read as days, so 15 minutes is 00:15:00 and 15 is fifteen days. The value must be greater than zero and less than 24 h — anything else refuses startup rather than silently widening or locking the bound. It is enforced by the caller- authentication stage before any `ICallerTokenMapper` runs, so replacing the mapper cannot drop it, and it is read once at startup: changing it requires a restart. The comparison permits the five-minute clock skew the JWT bearer handler allows by default, in both directions — a future iat beyond the skew is not freshness either. With a limit set, a token carrying no parsable iat is rejected (unprovable freshness). Rejection is a plain 401 caller_unauthenticated. Unset means the issuer's lifetime is the bound. |
| `CredProx:CallerToken:ClientClaimNames` | string[] | `["azp", "appid"]` | — | Claim names carrying the client (application) id, checked in order: azp for v2 tokens, appid for v1. Another OIDC issuer that names the claim differently is met by configuration, not code. |
| `CredProx:CallerToken:ScopeClaimNames` | string[] | `["roles", "scp"]` | — | Claim names carrying the token's scopes, checked in order: roles (app roles the client-credentials shape) and scp (delegated user tokens). A delegated scope claim (scp or scope) wins over the others whatever its position, so a delegated token gets its client's consented scopes, never the user's app roles. The raw names arrive because the caller-token scheme turns the stock JWT bearer handler's inbound claim mapping off (MapInboundClaims = false) — nothing renames them to the long claim types, and another issuer's claim naming is met by configuration here not by code. Caller tokens require named rules: a token gets exactly the operations its roles name; a caller without named rules admits no token. |

## `CredProx:Errors`

Options for CredProx:Errors: vendor error normalisation. Bound as a plain singleton, like the scrubbing options.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:Errors:Enabled` | bool | `true` | — | Whether vendor 4xx/5xx text-like error bodies are rewritten into RFC 7807 application/problem+json with the original payload embedded as the vendor_detail extension member. On by default; per-route opt-out via the CredProx.ErrorNormalisation = "off" route metadata. |
| `CredProx:Errors:MaxNormalisedBodyBytes` | long | `8192` | `CredProx:Errors:MaxNormalisedBodyBytes must be greater than 0.` | Maximum vendor error body, in bytes, that is buffered for normalisation. A body beyond the cap is forwarded byte-identical (a warning is logged) — never truncated into the problem document, never buffered without bound. Default 8192. |

## `CredProx:Health`

Credential-health options bound from CredProx:Health.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:Health:Enabled` | bool | `true` | — | Whether credential health monitoring is registered at all. With `false` neither the background probe loop nor the credprox health check is registered; the options, built-in probes and snapshot remain resolvable. Default `true`. |
| `CredProx:Health:ProbeInterval` | TimeSpan | `TimeSpan.FromMinutes(5)` | `The health probe interval must be positive. The health probe interval must be at most 49 days.` | How often the probes run. Default 5 minutes; must be positive and at most 49 days. The first round runs at startup, so health is meaningful before the first interval elapses. |
| `CredProx:Health:CertWarningDays` | int | `30` | `The certificate warning window cannot be negative.` | How far before expiry a client certificate turns health Degraded and logs the warning. Default 30 days; must not be negative. A certificate that has already expired is Unhealthy regardless. |
| `CredProx:Health:ProbeTimeout` | TimeSpan | `TimeSpan.FromSeconds(10)` | `The health probe timeout must be positive and at most 49 days.` | How long one probe may run before its round counts it Unhealthy ("the probe timed out") and moves on, so a hanging credential source cannot freeze the health snapshot. The probe's cancellation token is cancelled at the same moment. Default 10 seconds; must be positive and at most 49 days. |

## `CredProx:Metering`

Usage-metering options, bound from CredProx:Metering at startup. The metering leg arms through .AddOperations when this section is present — the section's presence is the switch, as for the other Operations legs. LLM token counting is a further per-route opt-in through `UsageRouteMetadata`.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:Metering:MaxUsageParseBytes` | long | `1024 * 1024` | `CredProx:Metering:MaxUsageParseBytes must be positive.` | Maximum response-body bytes parsed for a token usage report on opted-in routes. Bytes beyond the window still reach the caller unchanged and usage past the window counts as unmetered — never guessed. Bounds the peek's parse memory; the caller's stream is never buffered. |
| `CredProx:Metering:MaxReportedTokensPerField` | long | `100_000_000` | `CredProx:Metering:MaxReportedTokensPerField must be positive.` | Ceiling for ONE reported token field on opted-in routes. A report above it is refused: the field stays exactly as if that report had never arrived — never clamped, because a clamped number would still bill a fake one — and the refusal is counted in credprox.usage.rejected_reports. The default 100000000, sits far above any token count a real provider reports for a single field; raise it only against a vendor that legitimately bills larger single counts. Must be positive. |

## `CredProx:Resilience`

Resilience adapter options, bound from CredProx:Resilience at startup. The top-level values are the defaults for every cluster; `Clusters` overrides them per YARP cluster id. Each cluster gets its own retry/timeout pipeline over one shared circuit breaker.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:Resilience:AttemptTimeout` | TimeSpan | `TimeSpan.FromSeconds(30)` | `CredProx:Resilience:AttemptTimeout must be at least 00:00:00.0100000. CredProx:Resilience:AttemptTimeout must be at most 1.00:00:00.` | Timeout for a single upstream attempt; a fresh one applies to each retry. |
| `CredProx:Resilience:MaxRetries` | int | `3` | `CredProx:Resilience:MaxRetries must be >= 0 (0 disables retries).` | Maximum retry attempts after the first (idempotent methods only unless enabled). |
| `CredProx:Resilience:RetryBaseDelay` | TimeSpan | `TimeSpan.FromMilliseconds(500)` | `CredProx:Resilience:RetryBaseDelay must be at least greater than 00:00:00. CredProx:Resilience:RetryBaseDelay must be at most 1.00:00:00.` | Base delay between retry attempts (exponential backoff with jitter). |
| `CredProx:Resilience:RetryNonIdempotent` | bool | `false` | — | When `true`, non-idempotent methods (POST and friends) are retried too — only ever with a buffered body within `MaxRetriedBodyBytes`. Default `false`: POST is never retried unless you say so. |
| `CredProx:Resilience:MaxRetriedBodyBytes` | long | `1024 * 1024` | `CredProx:Resilience:MaxRetriedBodyBytes must be >= 0.` | Cap on a retried request body. A body of unknown length (streamed) or over the cap is never buffered and its request is never retried — same rule as refresh-on-401. |
| `CredProx:Resilience:FailureRatio` | double | `0.5` | `CredProx:Resilience:FailureRatio must be in (0, 1].` | Failure ratio (0..1) that opens the circuit within the sampling window. |
| `CredProx:Resilience:MinimumThroughput` | int | `8` | `CredProx:Resilience:MinimumThroughput must be >= 2.` | Minimum requests in the sampling window before the ratio can open the circuit. |
| `CredProx:Resilience:SamplingDuration` | TimeSpan | `TimeSpan.FromSeconds(30)` | `CredProx:Resilience:SamplingDuration must be at least 00:00:00.5000000. CredProx:Resilience:SamplingDuration must be at most 1.00:00:00.` | Sliding window the failure ratio is measured over. |
| `CredProx:Resilience:BreakDuration` | TimeSpan | `TimeSpan.FromSeconds(30)` | `CredProx:Resilience:BreakDuration must be at least 00:00:00.5000000. CredProx:Resilience:BreakDuration must be at most 1.00:00:00.` | How long an open circuit stays open before it half-opens to probe. |
| `CredProx:Resilience:Clusters` | Dictionary<string, ResilienceClusterOptions> | empty | — | Per-cluster overrides keyed by YARP cluster id. |
| `CredProx:Resilience:Clusters:<cluster-id>:AttemptTimeout` | TimeSpan? | no default | `CredProx:Resilience:Clusters:{cluster}:AttemptTimeout must be at least 00:00:00.0100000. CredProx:Resilience:Clusters:{cluster}:AttemptTimeout must be at most 1.00:00:00.` | Overrides `AttemptTimeout`. |
| `CredProx:Resilience:Clusters:<cluster-id>:MaxRetries` | int? | no default | `CredProx:Resilience:Clusters:{cluster}:MaxRetries must be >= 0.` | Overrides `MaxRetries`. |
| `CredProx:Resilience:Clusters:<cluster-id>:RetryBaseDelay` | TimeSpan? | no default | `CredProx:Resilience:Clusters:{cluster}:RetryBaseDelay must be at least greater than 00:00:00. CredProx:Resilience:Clusters:{cluster}:RetryBaseDelay must be at most 1.00:00:00.` | Overrides `RetryBaseDelay`. |
| `CredProx:Resilience:Clusters:<cluster-id>:RetryNonIdempotent` | bool? | no default | — | Overrides `RetryNonIdempotent`. |
| `CredProx:Resilience:Clusters:<cluster-id>:MaxRetriedBodyBytes` | long? | no default | `CredProx:Resilience:Clusters:{cluster}:MaxRetriedBodyBytes must be >= 0.` | Overrides `MaxRetriedBodyBytes`. |
| `CredProx:Resilience:Clusters:<cluster-id>:FailureRatio` | double? | no default | `CredProx:Resilience:Clusters:{cluster}:FailureRatio must be in (0, 1].` | Overrides `FailureRatio`. |
| `CredProx:Resilience:Clusters:<cluster-id>:MinimumThroughput` | int? | no default | `CredProx:Resilience:Clusters:{cluster}:MinimumThroughput must be >= 2.` | Overrides `MinimumThroughput`. |
| `CredProx:Resilience:Clusters:<cluster-id>:SamplingDuration` | TimeSpan? | no default | `CredProx:Resilience:Clusters:{cluster}:SamplingDuration must be at least 00:00:00.5000000. CredProx:Resilience:Clusters:{cluster}:SamplingDuration must be at most 1.00:00:00.` | Overrides `SamplingDuration`. |
| `CredProx:Resilience:Clusters:<cluster-id>:BreakDuration` | TimeSpan? | no default | `CredProx:Resilience:Clusters:{cluster}:BreakDuration must be at least 00:00:00.5000000. CredProx:Resilience:Clusters:{cluster}:BreakDuration must be at most 1.00:00:00.` | Overrides `BreakDuration`. |

## `CredProx:RouteMetadata`

The CredProx:RouteMetadata section: what the startup gate and the reload validator do with route metadata keys under the CredProx. prefix that no registered feature claims. Warn (the default) logs one warning per unclaimed key at startup and on every reload; Refuse fails startup and refuses a reload that introduces one, the previous configuration keeping serving.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:RouteMetadata:UnknownKeys` | string | `"Warn"` | `CredProx:RouteMetadata:UnknownKeys must be Warn or Refuse, not '{options.UnknownKeys}'.` | Warn (default) or Refuse. |

## `CredProx:Scrubbing`

Response scrubbing options bound from CredProx:Scrubbing: the safety net that removes an injected credential from an upstream response that reflects it back (error pages, echo endpoints).

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:Scrubbing:Enabled` | bool | `true` | — | Whether credentials injected on a request are scrubbed out of text-like upstream responses and response headers. Default `true`: the library's promise is that the caller never sees the credential. The scan runs only when a value was actually injected and the response content type is text-like, so everything else passes through byte-identical. Disable only when even that cost is unacceptable — reflected secrets then reach the caller. |
| `CredProx:Scrubbing:FailClosed` | bool | `false` | — | Fail closed instead of forwarding responses the scrubber cannot inspect: a non-text or missing media type, an unknown or chained content encoding, or a body in a charset the byte matcher cannot read (utf-16/utf-32 family, stateful names like iso-2022-jp, any unknown declared name — charsets are matched by name, case-insensitively, with one pair of surrounding double quotes stripped, and the readable ASCII-compatible charsets — utf-8/utf8 us-ascii/ascii, iso-8859-1 through iso-8859-11 and iso-8859-13 through iso-8859-16 (there is no iso-8859-12: reserved and withdrawn), and windows-1250 through windows-1258, the complete published set, matched by exact name — are scrubbed like any other body) is replaced with a credprox.response_uninspectable problem response, on success responses and error responses alike: a refused 2xx/3xx answers 502, a vendor 4xx/5xx keeps its status. A response with no body (empty HEAD, a bodiless redirect) is never refused, and a declared non-zero Content-Length counts as a body except on a HEAD, where the method alone decides. Default `false`: those classes are forwarded byte-identical and one warning per route and shape names the class; a refusal instead logs one warning that says the body was REFUSED naming the class and the route — the pass-through warning stays only on the paths that really forward. This option requires `Enabled`: FailClosed with scrubbing switched off can refuse nothing (nothing is inspected) and is rejected at startup. Turn this on when an echoed credential inside an unopened body is a worse outcome than refusing that response; bodies the matcher can read — every readable charset above included — are scrubbed never refused, and requests that injected no credential are never refused at all. A secret that contains non-ASCII characters is matched only in its UTF-8 bytes. Alias spellings such as latin1, l1, iso8859-1 and cp1252 are not on the readable list. With the fail-closed option they are refused; in the default mode their bytes are searched as-is, which finds a plain ASCII echo but is not guaranteed. Declare the canonical name. The gate reads the DECLARED charset, never the bytes: a response that misreports its charset is not detected. |

## `CredProx:Throttling`

Outbound throttling options, bound from CredProx:Throttling at startup. The top-level values are the defaults for every cluster; `Clusters` overrides them per YARP cluster id. Limits are per cluster, never global.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProx:Throttling:PermitsPerInterval` | int | `0` | `CredProx:Throttling:PermitsPerInterval must be >= 0 (0 disables the rate limit).` | Permits allowed per `Interval` per cluster; 0 disables the rate limit. |
| `CredProx:Throttling:Interval` | TimeSpan | `TimeSpan.FromSeconds(1)` | `CredProx:Throttling:Interval must be positive. CredProx:Throttling:Interval must be at most about 49.7 days.` | The rate-limit window; only used when `PermitsPerInterval` is set. Must be positive and at most about 49.7 days. |
| `CredProx:Throttling:MaxConcurrency` | int | `0` | `CredProx:Throttling:MaxConcurrency must be >= 0 (0 disables the concurrency limit).` | Maximum in-flight requests per cluster; 0 disables the concurrency limit. |
| `CredProx:Throttling:QueueLimit` | int | `20` | `CredProx:Throttling:QueueLimit must be >= 0.` | How many requests may queue per cluster waiting for a permit; beyond this a request is rejected immediately with 429 (credprox.throttled). |
| `CredProx:Throttling:MaxQueueWait` | TimeSpan | `TimeSpan.FromSeconds(5)` | `CredProx:Throttling:MaxQueueWait must be positive. CredProx:Throttling:MaxQueueWait must be at most about 49.7 days.` | How long a queued request waits for a permit (or out of a vendor pause) before it is rejected with 429. The bound covers the whole wait: time spent waiting out a vendor pause is taken from the time left for the limiter's queue. Must be positive and at most about 49.7 days. |
| `CredProx:Throttling:PauseOnVendorThrottle` | bool | `true` | — | When `true` (default), a vendor 429 with Retry-After pauses for that duration; queued work waits, new work beyond the wait bound gets 429. A request with an admitted partition pauses only its route's credential and that partition on the cluster; unpartitioned traffic, which shares one vendor quota, pauses all of the cluster's unpartitioned traffic, whichever caller drew the 429. |
| `CredProx:Throttling:MaxPause` | TimeSpan | `TimeSpan.FromMinutes(1)` | `CredProx:Throttling:MaxPause must be positive. CredProx:Throttling:MaxPause must be at most about 49.7 days.` | Cap on a vendor-advertised pause, so a hostile Retry-After cannot wedge a cluster. Must be positive and at most about 49.7 days. |
| `CredProx:Throttling:MaxPauseWaiters` | int | `256` | `CredProx:Throttling:MaxPauseWaiters must be >= 0 (0 disables the pause-waiter bound).` | The most callers that may wait out a vendor pause at once. Pause waiters precede limiter acquisition, so QueueLimit never counted them; without this bound a long pause lets every concurrent request wait uncounted. The default 256 is above any concurrency a single-cluster deployment sends during a pause today; 0 disables the bound. |
| `CredProx:Throttling:Clusters` | Dictionary<string, ThrottleClusterOptions> | empty | — | Per-cluster overrides keyed by YARP cluster id. |
| `CredProx:Throttling:Clusters:<cluster-id>:PermitsPerInterval` | int? | no default | `CredProx:Throttling:Clusters:{cluster}:PermitsPerInterval must be >= 0.` | Overrides `PermitsPerInterval`. |
| `CredProx:Throttling:Clusters:<cluster-id>:Interval` | TimeSpan? | no default | `CredProx:Throttling:Clusters:{cluster}:Interval must be positive. CredProx:Throttling:Clusters:{cluster}:Interval must be at most about 49.7 days.` | Overrides `Interval`. |
| `CredProx:Throttling:Clusters:<cluster-id>:MaxConcurrency` | int? | no default | `CredProx:Throttling:Clusters:{cluster}:MaxConcurrency must be >= 0.` | Overrides `MaxConcurrency`. |
| `CredProx:Throttling:Clusters:<cluster-id>:QueueLimit` | int? | no default | `CredProx:Throttling:Clusters:{cluster}:QueueLimit must be >= 0.` | Overrides `QueueLimit`. |
| `CredProx:Throttling:Clusters:<cluster-id>:MaxQueueWait` | TimeSpan? | no default | `CredProx:Throttling:Clusters:{cluster}:MaxQueueWait must be positive. CredProx:Throttling:Clusters:{cluster}:MaxQueueWait must be at most about 49.7 days.` | Overrides `MaxQueueWait`. |
| `CredProx:Throttling:Clusters:<cluster-id>:PauseOnVendorThrottle` | bool? | no default | — | Overrides `PauseOnVendorThrottle`. |
| `CredProx:Throttling:Clusters:<cluster-id>:MaxPause` | TimeSpan? | no default | `CredProx:Throttling:Clusters:{cluster}:MaxPause must be positive. CredProx:Throttling:Clusters:{cluster}:MaxPause must be at most about 49.7 days.` | Overrides `MaxPause`. |
| `CredProx:Throttling:Clusters:<cluster-id>:MaxPauseWaiters` | int? | no default | `CredProx:Throttling:Clusters:{cluster}:MaxPauseWaiters must be >= 0 (0 disables the pause-waiter bound).` | Overrides `MaxPauseWaiters` for this cluster. |

## `CredProxAI:Models`

The per-caller model allow-list under the package's own top-level CredProxAI:Models section (never under CredProx:, which refuses unknown keys; environment variables are CredProxAI__Models__…). A caller's list names the models it may ask for: exact, case-sensitive names, or a name with a trailing * for a prefix. A caller with no list is refused while the route enforces models unless `UnlistedCallers` says otherwise.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `CredProxAI:Models:Callers` | Dictionary<string, string[]> | empty | — | Per-caller model lists, keyed by caller id. |
| `CredProxAI:Models:UnlistedCallers` | UnlistedCallersMode | `UnlistedCallersMode.Refuse` | — | What a caller with no list does on an enforcing route. Default: Refuse. |
| `CredProxAI:Models:MaxInspectionBytes` | long | `1024 * 1024` | — | The inspection cap for the request body the allow-list reads, in bytes. A body over the cap is refused fail-closed; the aggregate body bound rides the measured hand-off on top of this. |

## `CredProx:Credentials` (per credential)

One sub-section per credential name. `Type` selects the options below; every key of the chosen type binds under the credential's sub-section. Unknown keys refuse startup.

### Type `Hmac` (`HmacOptions`)

Options for the Hmac credential type: a shared key plus the canonical-string recipe the `HmacSignFeature` applies at `Sign`. This is a signature-style credential — the key is never attached to the request; only the computed signature is.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `Secret` | string? | required | — | The shared key: a secret: reference or a literal. Required. Never attached logged or placed in an error message. |
| `Algorithm` | HmacAlgorithm | `HmacAlgorithm.SHA256` | — | The HMAC algorithm. Default `SHA256`. |
| `Encoding` | HmacSignatureEncoding | `HmacSignatureEncoding.HexLower` | — | How the raw signature is encoded. Default `HexLower`. |
| `Components` | List<string> | empty | — | The ordered canonical-string components. Each entry is one of method path, query, timestamp, bodyHash, or header:&lt;Name&gt;. Required, non-empty. A header:&lt;Name&gt; component on a request where the header is absent contributes an empty string — and so does one present with an empty value: the two canonicalize identically so a signature cannot tell them apart. |
| `Separator` | string | `"\n"` | — | The string joined between components. Default "\n". A method, header, path or query value that carries the separator (or, for a multi-value header, carries the , that joins its values) makes the canonical string ambiguous — two distinct requests would sign identically — so such requests are refused with a credprox.canonical_ambiguous problem response instead of being signed. A separator that is legal inside header values (| &amp;, :, ,, space) therefore risks refusals on real traffic; the newline default cannot occur in a validated header value. An empty Separator concatenates the components outright, for vendor schemes that sign a bare concatenation. The separator check cannot apply then (every value contains the empty string), so such requests keep being signed and each credential configured this way gets one startup warning naming it; the other ambiguity refusals still apply — a multi-value header whose values carry a comma, and a signed name present on both header collections. |
| `TimestampFormat` | HmacTimestampFormat | `HmacTimestampFormat.UnixSeconds` | — | How the timestamp component and timestamp header are formatted. Default `UnixSeconds`. |
| `SignatureHeader` | string? | required | — | The request header the signature is written to (replacing any caller value). Required. |
| `TimestampHeader` | string? | no default | — | An optional header the timestamp is also written to, so a verifier can read it without parsing the canonical string; `null` writes none. |
| `SchemePrefix` | string? | no default | — | A literal written before the signature inside the signature header (for example "HMAC-SHA256 "); `null` writes the raw signature. |
| `BufferBody` | bool | `false` | `MaxBodyBytes must be positive when BufferBody is enabled.` | Whether the outbound body is buffered so bodyHash can be computed. Default `false`: buffering conflicts with YARP streaming so it is opt-in and required only when the recipe includes bodyHash. |
| `MaxBodyBytes` | long | `1024 * 1024` | `MaxBodyBytes must be positive when BufferBody is enabled.` | The buffered-body size cap in bytes. A body over the cap answers 413 credprox.body_too_large_to_sign and is not forwarded. Default 1 MiB. |
| `Partition` | PartitionConfigOptions? | no default | — | The partition block (From + Allowed) gating every use of the partition value for this credential; `null` when unpartitioned. |
| `Partition:From` | string? | no default | — | Where the partition comes from, in spec form (header:X-API-Env). Required when the block is present. |
| `Partition:Allowed` | List<string> | empty | — | The exact partition values admitted (ordinal match). Required non-empty when the block is present — a partition block without an allow-list would gate nothing. |

### Type `JwtAssertion` (`JwtAssertionOptions`)

Options for the JwtAssertion credential type: signs an assertion with a key or certificate (RS256/ES256/PS256) and exchanges it for an access token at the configured endpoint. The exchanged token — not the assertion — is cached per (credential, partition) and attached to the request.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `Algorithm` | JwtAssertionAlgorithm | `JwtAssertionAlgorithm.RS256` | — | The signing algorithm. Default `RS256`. |
| `SigningKey` | string? | no default | — | The signing key: a secret: reference or a literal holding a PEM-encoded private key (PKCS#8). Mutually exclusive with `SigningCertificate` one of the two is required. |
| `SigningCertificate` | string? | no default | — | The signing certificate: a secret: reference or a literal holding a base64-encoded PKCS#12 (PFX) blob whose private key signs the assertion. Mutually exclusive with `SigningKey`. |
| `SigningCertificatePassword` | string? | no default | — | The password of the `SigningCertificate` PKCS#12 blob: a secret: reference or a literal; `null` for a blob without one. Valid only with `SigningCertificate`. It is never logged or put in an error message. |
| `KeyId` | string? | no default | `KeyId must not be blank when set.` | The assertion header's kid, sent as given with either `SigningKey` or `SigningCertificate`; `null` omits it. Set it to the id the identity provider registered for the key when it picks the verification key by kid from a JWKS with several keys (Okta, Auth0). |
| `Issuer` | string? | required | — | The iss claim. Required. Accepts the {partition} and {secret:...} template forms. |
| `Subject` | string? | no default | — | The sub claim; `null` omits it. Some vendors want the issuer repeated, some an app/installation id. Accepts the {partition} and {secret:...} template forms. |
| `Audience` | string? | required | — | The aud claim. Required. Accepts the {partition} and {secret:...} template forms. |
| `Lifetime` | TimeSpan | `TimeSpan.FromMinutes(5)` | `Lifetime must be positive.` | Assertion lifetime from issuance. Default five minutes (GitHub caps at ten). |
| `ClockSkew` | TimeSpan | `TimeSpan.Zero` | `ClockSkew must not be negative.` | Clock skew tolerance: iat is moved back and exp forward by this amount. Default zero. |
| `Exchange` | JwtAssertionExchange | `JwtAssertionExchange.ClientAssertion` | — | How the assertion is exchanged for a token. Default `ClientAssertion`. |
| `TokenEndpoint` | string? | required | `TokenEndpoint must be an absolute http(s) URL.` | The exchange/token endpoint URL. Required. Accepts the {partition} and {secret:...} template forms. |
| `ClientId` | string? | no default | — | The client_id form parameter for `ClientAssertion` mode; a secret: reference or a literal. Optional there, unused elsewhere. |
| `Scope` | string? | no default | — | The scope value: sent as a form parameter for the exchange by default carried inside the signed assertion instead when `ScopeInAssertion` is on. |
| `ScopeInAssertion` | bool | `false` | — | Mints `Scope` as the scope claim inside the signed assertion and omits the scope form parameter — one supplier, never both. Google requires scope in the claim set and its token request carries only grant_type and assertion; other vendors want the form parameter. Default `false`: the claim set and the form keep today's exact bytes. Startup refuses this option on with no `Scope`. |
| `TokenField` | string | `"access_token"` | — | The JSON field carrying the access token in the exchange response. Default access_token; GitHub App uses token. |
| `ExpiresInField` | string? | `"expires_in"` | — | The JSON field carrying the lifetime in seconds; `null` skips it. Default expires_in. Parsed as a JSON number independently of the machine culture; a finite positive value sets the lifetime. Any other value gives way to a usable `ExpiresAtField` expiry first; when none resolves, the rule every token provider shares applies. Missing or JSON null falls back to `DefaultLifetime` silently; 0 or an empty string falls back with one warning per credential; a negative, non-finite, thousands-grouped or otherwise non-numeric value is a protocol violation that rejects the response with nothing cached. A lifetime above 24 hours is capped to 24 hours with one warning per credential. Messages and warnings name the field as configured here. |
| `ExpiresAtField` | string? | no default | — | The JSON field carrying an absolute expiry (GitHub App's expires_at) consulted when `ExpiresInField` is absent or unusable (zero, empty, negative, non-finite or unparseable). Read culture-invariantly: an offset-less text value is UTC (never host-local), a JSON number is epoch seconds, and a present-but-unparseable value falls back with one warning per credential. An expiry already at or before the current time is unusable — like a negative `ExpiresInField`, it rejects the response when no usable `ExpiresInField` resolved it. A resulting lifetime above 24 hours is capped to 24 hours with one warning per credential. `null` skips it. |
| `DefaultLifetime` | TimeSpan | `TimeSpan.FromHours(1)` | `DefaultLifetime must be positive.` | Lifetime assumed when the response carries no usable expiry: no expiry field, an `ExpiresInField` that is zero or an empty string, and no usable `ExpiresAtField`. An unusable-but-invalid value (negative, non-finite thousands-grouped, non-numeric) does not fall back; it rejects the response when no expiry field resolved. `DefaultLifetime` itself is never capped. Must be positive. Default one hour. |
| `Partition` | PartitionConfigOptions? | no default | — | The partition block (From + Allowed) gating every use of the partition value for this credential; `null` when unpartitioned. |
| `Partition:From` | string? | no default | — | Where the partition comes from, in spec form (header:X-API-Env). Required when the block is present. |
| `Partition:Allowed` | List<string> | empty | — | The exact partition values admitted (ordinal match). Required non-empty when the block is present — a partition block without an allow-list would gate nothing. |
| `Connection` | string? | no default | — | A CredProx:Connections name whose client certificate the exchange call also presents; `null` for the plain token client. |
| `TokenTypeName` | string | `"Bearer"` | — | The scheme written before the access token in the Authorization header. Default "Bearer"; set empty to attach the raw token. |

### Type `KeyPool` (`KeyPoolOptions`)

Options for the KeyPool credential type: several API keys for one vendor, attached under one header name like `StaticKeyOptions`, rotated round robin over the healthy keys. A key the vendor answers 429 for cools down for the response's Retry-After, or `CooldownSeconds` when the response carries none; later requests skip cooled keys, and when every key is cooling the caller answers 429 with the shortest remaining Retry-After and no vendor call is made. Keys are named by their position in the pool, never by value.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `Secrets` | List<string> | empty | — | The keys, each a secret: reference or a literal. At least one required. |
| `Location` | CredentialLocation | `CredentialLocation.Header` | — | Attach as a header or query parameter. Default `Header`. |
| `Name` | string? | required | — | The header or query parameter name. Required. |
| `Prefix` | string? | no default | — | Literal prefix written before the key inside the header/parameter (for example "Bearer "); default attaches the raw key. |
| `CooldownSeconds` | int | `30` | `KeyPool CooldownSeconds must be positive (got {options.CooldownSeconds}).` | The cooldown applied when the vendor answers 429 without a usable Retry-After. Default 30 seconds; must be positive. |

### Type `LoginExchange` (`LoginExchangeOptions`)

Options for the LoginExchange credential type: a login endpoint that returns the credential value, with Basic or form credentials and the token read from the raw body, a JSON path, a response header or a cookie. Endpoint, user and password may be templates containing {partition} and {secret:...}; per-partition secrets resolve per request. The token is attached to the Authorization header by default; with `Location` set to `Cookie` it is replayed as a session cookie instead.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `LoginEndpoint` | string? | required | — | The login endpoint; may contain {partition} and {secret:...} templates. Required. |
| `Method` | string | `"GET"` | — | The login request method, GET or POST. Default GET. |
| `Basic` | LoginExchangeCredentials? | no default | — | User and password sent as HTTP Basic on the login request; values may be templates. Mutually exclusive with `Form`. |
| `Basic:User` | string? | no default | — | The user name template or literal. |
| `Basic:Password` | string? | no default | — | The password template or literal. |
| `Form` | LoginExchangeCredentials? | no default | — | User and password sent as form fields on the login request; values may be templates. Mutually exclusive with `Basic`. |
| `Form:User` | string? | no default | — | The user name template or literal. |
| `Form:Password` | string? | no default | — | The password template or literal. |
| `Response` | LoginExchangeResponse | `LoginExchangeResponse.RawBody` | — | Where the token is read from in the login response. Default `RawBody`. |
| `ResponseField` | string? | no default | `Name or ResponseField is required when Location is Cookie: the cookie to replay must be named.` | The JSON property path (`JsonPath`), response header name (`Header`) or cookie name (`Cookie`). Required for those modes. |
| `DefaultLifetime` | TimeSpan | `TimeSpan.FromHours(1)` | `DefaultLifetime must be positive.` | Assumed token lifetime; the login response carries no expiry. Default one hour. Set it a little below the vendor's real session lifetime (for example 00:55:00 for a one-hour session) so the token is renewed before it expires. |
| `Partition` | PartitionConfigOptions? | no default | — | The partition block (From + Allowed) gating every use of the partition value for this credential; `null` when unpartitioned. |
| `Partition:From` | string? | no default | — | Where the partition comes from, in spec form (header:X-API-Env). Required when the block is present. |
| `Partition:Allowed` | List<string> | empty | — | The exact partition values admitted (ordinal match). Required non-empty when the block is present — a partition block without an allow-list would gate nothing. |
| `Connection` | string? | no default | — | A CredProx:Connections name whose client certificate the token call also presents; `null` for the plain token client. |
| `AttachPrefix` | string | `string.Empty` | — | The scheme written before the token in the Authorization header. Default empty — the raw token, as many login endpoints return it. Not supported when `Location` is `Cookie`: a cookie carries the raw value. |
| `Location` | CredentialLocation | `CredentialLocation.Header` | `Name or ResponseField is required when Location is Cookie: the cookie to replay must be named.` | Where the token is placed on the vendor request: `Header` (default, the classic exchange) or `Cookie` for session-cookie vendors. `Query` is not supported. |
| `Name` | string? | no default | `Name or ResponseField is required when Location is Cookie: the cookie to replay must be named.` | The header name in header mode (default Authorization) or the cookie name in cookie mode (default: `ResponseField`, the cookie the login returned). |

### Type `OAuthClientCredentials` (`OAuthClientCredentialsOptions`)

Options for the OAuthClientCredentials credential type: token endpoint, client authentication style, scopes and audience. Bound from a CredProx:Credentials:&lt;name&gt; section.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `TokenEndpoint` | string? | required | `TokenEndpoint must be an absolute http(s) URL.` | The token endpoint URL. Required. |
| `ClientAuthentication` | OAuthClientAuthentication | `OAuthClientAuthentication.BasicHeader` | — | How the client authenticates to the token endpoint. Default `BasicHeader`. |
| `ClientId` | string? | required | — | The client id: a secret: reference or a literal. Required. |
| `ClientSecret` | string? | no default | — | The client secret: a secret: reference or a literal. Optional (public clients). |
| `Scope` | string? | no default | — | Optional scope parameter sent to the token endpoint. |
| `Audience` | string? | no default | — | Optional audience parameter sent to the token endpoint. |
| `DefaultLifetime` | TimeSpan | `TimeSpan.FromHours(1)` | `DefaultLifetime must be positive.` | Lifetime assumed when the token response carries no usable expires_in: the field absent, JSON null, an empty string (logs one warning per credential) or 0 (some IdPs use 0 for "no stated expiry"; that case also logs one warning per credential). A negative, non-finite, thousands-grouped or otherwise non-numeric expires_in is a protocol violation and does not fall back: the response is rejected, the request fails credprox.credential_unavailable (502) and nothing is cached. An accepted lifetime above 24 hours is capped to 24 hours with one warning per credential; `DefaultLifetime` itself is never capped. Must be positive. Default one hour. |
| `Partition` | PartitionConfigOptions? | no default | — | The partition block (From + Allowed) gating every use of the partition value for this credential; `null` when unpartitioned. |
| `Partition:From` | string? | no default | — | Where the partition comes from, in spec form (header:X-API-Env). Required when the block is present. |
| `Partition:Allowed` | List<string> | empty | — | The exact partition values admitted (ordinal match). Required non-empty when the block is present — a partition block without an allow-list would gate nothing. |
| `Connection` | string? | no default | — | A CredProx:Connections name whose client certificate the token call also presents (mTLS vendors like ADP); `null` for the plain token client. |
| `TokenTypeName` | string | `"Bearer"` | — | The scheme written before the access token in the Authorization header. Default "Bearer"; set empty to attach the raw token. |

### Type `StaticKey` (`StaticKeyOptions`)

Options for the StaticKey credential type: a fixed key resolved from a secret: reference (or literal), attached as a header or query parameter, replacing any existing value.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `Secret` | string? | required | — | The key: a secret: reference or a literal. Required. |
| `Location` | CredentialLocation | `CredentialLocation.Header` | — | Attach as a header or query parameter. Default `Header`. |
| `Name` | string? | required | — | The header or query parameter name. Required. |
| `Prefix` | string? | no default | — | Literal prefix written before the key inside the header/parameter (for example "Bearer "); default attaches the raw key. |

### Type `TokenCredential` (`TokenCredentialOptions`)

Options for the add-on TokenCredential credential type: an Azure.Core.TokenCredential (for example a managed identity) exchanged for a token scoped to `Scope`, attached as a bearer header.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `Scope` | string | `string.Empty` | — | The scope (resource) requested from the token credential. Required. |
| `TokenTypeName` | string | `"Bearer"` | — | The scheme used on the Authorization header. Default Bearer. |

### Type `TokenExchange` (`TokenExchangeOptions`)

Options for the TokenExchange credential type: exchanges the caller's inbound user token for a downstream token at the configured identity provider. CredProx validates the inbound token itself (signature, issuer, audience, lifetime) before trusting its subject — the per-user cache key must be non-forgeable. The exchanged token — never the inbound one — is cached per (credential, partition + subject) and attached to the request.

| Key | Type | Default | Allowed | Description |
| --- | ---- | ------- | ------- | ----------- |
| `Mode` | TokenExchangeMode | `TokenExchangeMode.Rfc8693` | — | The exchange wire shape. Default `Rfc8693`. |
| `Authority` | string? | no default | — | The IdP's OIDC authority URL (discovery supplies the JWKS and, unless `TokenEndpoint` is set, the token endpoint). Mutually exclusive with an explicit `JwksUri`; one of the two validation sources is required. Accepts the {partition} and {secret:...} template forms. |
| `Issuer` | string? | no default | — | The expected token iss. Required with `JwksUri`; when `Authority` is set it defaults to the discovered issuer. |
| `JwksUri` | string? | no default | — | The JWKS endpoint, used instead of `Authority` discovery. Accepts the {partition} and {secret:...} template forms. |
| `RequireHttpsMetadata` | bool | `true` | — | Requires the key material that validates inbound user tokens — the authority discovery document and any directly configured `JwksUri` — to be fetched over https. Default `true`, the ASP.NET Core JwtBearer contract: over plain http anyone on the network path can swap the signing keys and forge an inbound token that CredProx then exchanges. Setting `false` supports a private-network http IdP and is a deliberate security trade. The startup validator refuses an http `Authority` or `JwksUri` unless opted out; runtime fetches fail closed on the same rule, including for a template-expanded http URL. |
| `InboundAudience` | string? | required | `InboundAudience is required: the inbound token must be minted for this proxy's API.` | The required inbound token audience — mandatory. Without an audience check any token the issuer minted for any other client becomes exchangeable (token confusion). The name says which side it reads: the caller's inbound token, not the requested token's audience (`RequestedAudience`) or another bag's assertion audience. Accepts the {partition} and {secret:...} template forms. |
| `SubjectClaim` | string | `"sub"` | `SubjectClaim must not be empty.` | The claim carrying the user subject for the per-user cache key and audit. Default sub; Entra scenarios may prefer oid. |
| `ClockSkew` | TimeSpan | `TimeSpan.FromMinutes(5)` | `ClockSkew must not be negative.` | Inbound-token clock-skew tolerance. Default five minutes (the JwtBearer convention). |
| `TokenEndpoint` | string? | no default | — | The exchange/token endpoint. When unset with `Authority`, the discovered token_endpoint is used. Required when neither discovery nor a default exists. Accepts the {partition} and {secret:...} template forms. |
| `ClientId` | string? | required | — | The client_id for the exchange call. Required (a confidential client). A secret: reference or a literal; accepts the {partition} and {secret:...} template forms. |
| `ClientSecret` | string? | no default | — | The client_secret: a secret: reference or a literal. Optional only for IdPs that authenticate this client another way. Accepts the {partition} and {secret:...} template forms. |
| `ClientAuthentication` | OAuthClientAuthentication | `OAuthClientAuthentication.BasicHeader` | — | Client authentication for the exchange call. Default Basic header. |
| `Scope` | string? | no default | — | Optional scope for the exchanged token. Accepts the {partition} and {secret:...} template forms. |
| `SubjectTokenType` | string? | no default | — | RFC 8693 subject_token_type. Default urn:ietf:params:oauth:token-type:access_token. |
| `RequestedTokenType` | string? | no default | — | RFC 8693 requested_token_type; `null` omits it. |
| `IssuedTokenType` | string? | no default | — | RFC 8693 issued_token_type; `null` omits it. |
| `RequestedAudience` | string? | no default | — | RFC 8693 aud — the audience of the requested token (distinct from the inbound `InboundAudience` that is validated); `null` omits it. |
| `Act` | string? | no default | — | RFC 8693 act (actor claim, JSON); `null` omits it. For on-behalf-of chains built by CredProx itself, not for caller-supplied actors. |
| `TokenField` | string | `"access_token"` | — | The JSON field carrying the access token in the exchange response. Default access_token. |
| `ExpiresInField` | string? | `"expires_in"` | — | The JSON field carrying the lifetime in seconds (RFC 6749 expires_in); `null` skips it. Default expires_in. Parsed as a JSON number independently of the machine culture; a finite positive value sets the lifetime. Missing or JSON null falls back to `DefaultLifetime` silently; 0 or an empty string falls back with one warning per credential. A negative, non-finite, thousands-grouped or otherwise non-numeric value is a protocol violation: the response is rejected and nothing is cached. A lifetime above 24 hours is capped to 24 hours with one warning per credential. Messages and warnings name the field as configured here; `DefaultLifetime` itself is never capped. |
| `DefaultLifetime` | TimeSpan | `TimeSpan.FromHours(1)` | `DefaultLifetime must be positive.` | Lifetime assumed when the response carries no usable expiry: the expiry field absent, JSON null, an empty string, or 0 (the last two log one warning per credential). A negative, non-finite, thousands-grouped or otherwise non-numeric value does not fall back; it rejects the response. Must be positive. Default one hour. |
| `Partition` | PartitionConfigOptions? | no default | — | The partition block (From + Allowed) gating every use of the partition value for this credential; `null` when unpartitioned. |
| `Partition:From` | string? | no default | — | Where the partition comes from, in spec form (header:X-API-Env). Required when the block is present. |
| `Partition:Allowed` | List<string> | empty | — | The exact partition values admitted (ordinal match). Required non-empty when the block is present — a partition block without an allow-list would gate nothing. |
| `Connection` | string? | no default | — | A CredProx:Connections name whose client certificate the exchange call also presents; `null` for the plain token client. |
| `TokenTypeName` | string | `"Bearer"` | — | The scheme written before the exchanged token in the Authorization header. Default "Bearer"; set empty to attach the raw token. |

## Dictionary sections

### `CredProx:Callers`

Caller identities: one sub-section per caller id. The binder accepts exactly these keys at each level; any other key refuses startup and reload. `<n>` is a list index.

| Path | Keys |
| ---- | ---- |
| `CredProx:Callers:<caller-id>` | `Keys`, `Operations`, `Limits`, `TokenClientIds`, `QueryParameterName` |
| `CredProx:Callers:<caller-id>:Keys:<n>` | `KeyId`, `KeyHash`, `ExpiresAt` |
| `CredProx:Callers:<caller-id>:Operations:<n>` | `Route`, `Methods`, `Paths`, `Name` |
| `CredProx:Callers:<caller-id>:Limits` | `PermitsPerInterval`, `Interval`, `Clusters`, `MaxHeldInbound` |
| `CredProx:Callers:<caller-id>:Limits:Clusters:<cluster-id>` | `PermitsPerInterval`, `Interval` |

### `CredProx:Connections`

Named outbound connections (one sub-section per connection name).

Fixed keys: `ClientCertificate`, `ClientCertificatePassword`.

### `CredProx:Destinations`

Named destinations (one sub-section per destination name); each carries its partition and connection settings.

### `CredProx:KillSwitch`

Takes exactly two keys, each a list of ids: `Clusters` (`List<string>`), `Callers` (`List<string>`). A request whose YARP cluster id is under `Clusters` answers `503 credprox.vendor_disabled`; an authenticated caller whose id is under `Callers` answers `503 credprox.caller_disabled`. Neither is forwarded. Changes apply on configuration reload. Any other key, a single value instead of a list, or a blank entry refuses startup and reload.

### `CredProx:Secrets`

Named secrets (one sub-section per secret name) referenced from credentials and callers as `secret:<name>`.


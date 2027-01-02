# Upgrading CredProx

This page lists what to check and change when you move from one CredProx version to
the next. The newest step comes first. If you skip versions, apply every step between
your version and the target, oldest first.

CredProx is pre-1.0, so a minor version may contain breaking changes. Each one is listed
in [CHANGELOG.md](../CHANGELOG.md) under `### Breaking`, with its replacement. The last
section explains how to read a CHANGELOG entry as an operator.

## 0.23 → 0.24: the CredProx.AI package

Token-usage metering moves from CredProx.Operations to the new CredProx.AI
package. Config changes:

- The builder chain gains `.AddAi()` after `.AddOperations()`:

      before: builder.AddCredProx(configuration).AddOperations();
      after:  builder.AddCredProx(configuration).AddOperations().AddAi();

  Without `.AddAi()` the readers never register and token usage is unmetered;
  generic metering (requests, bytes) is unchanged either way. The `IUsageReader`
  contract itself stays in CredProx.Operations, unchanged; only the concrete
  readers move.

- The per-route usage-format metadata key is renamed:

      before: "Metadata": { "CredProx.Metering.Usage": "openai" }
      after:  "Metadata": { "CredProx.AI.Usage": "openai" }

  A route left on the old key fails the configuration load at startup and on
  every reload, naming the new key; it is never silently ignored.

- The model allow-list opt-in value names the form:

      "Metadata": { "CredProx.AI.Models": "body" }            // the JSON body's model
      "Metadata": { "CredProx.AI.Models": "azure-deployment" } // the deployment segment of the path the vendor receives

  Any other value is refused at startup and on every reload. A route that opts in
  never forwards unchecked: a request with no caller identity (an anonymous route,
  or a host with no callers) is refused with reason `no_caller`.

- `CredProx.AI` gains the `KeyPool` credential type (additive): a credential whose
  `Type` is `KeyPool` holds several secret references under one header name and rotates
  them round robin, cooling a key the vendor `429`s for. No existing configuration
  changes; the new code is `credprox.key_pool_cooled` (429).

- Presets are removed. The `CredProx:Presets` section and the credential `Preset`
  key are gone, and `IPresetSource` leaves CredProx.Abstractions. A credential
  that names a preset now fails startup and reload as an unknown key; write the
  vendor's settings into the credential itself, as every sample does.

- The model allow-list and, later in the minor, the credential key pools configure
  under the package's own top-level `CredProxAI` section — never under `CredProx:`,
  which refuses unknown keys — so environment variables are `CredProxAI__Models__…`:

      CredProxAI:Models:Callers:chat-app:0 = "gpt-4"
      CredProxAI:Models:UnlistedCallers = "Refuse"   # the default
      CredProxAI:Models:MaxInspectionBytes = "1048576"

  A route opts into enforcement with the `CredProx.AI.Models` route metadata.

- Compatibility shims are gone: the three-argument `DefaultCallerTokenMapper`
  constructor is removed (call the two-argument one); a stale `CredProx.Metering.Usage`
  route key is no longer refused by a dedicated validator but is an unclaimed
  route-metadata key (warned by default, refused under `Refuse`); removed built-in
  presets and the removed Entra OBO mode no longer carry "removed in" messages.

- Route metadata keys under the `CredProx.` prefix that no registered feature claims
  warn once per key at startup and on every reload; `CredProx:RouteMetadata:UnknownKeys=Refuse`
  refuses them instead. No action is needed to upgrade — the default only warns — but
  hosts that enforce models should turn `Refuse` on so a route opting in without
  `.AddAi()` fails startup instead of forwarding unchecked.

The new package ships without an API baseline: ApiCompat validation is off for
CredProx.AI until the first published release creates its baseline.

## 0.22 → 0.23: the deep audit's three streams, connection upgrades, and the analysis toolchain

No public API is removed and no configuration key is renamed. The items below change
what a working setup sees at run time, and a few refuse configuration that used to
bind silently.

- **A caller operation's `Route`, or a `Limits` value, written as a list or a block is
  refused.** Before, it bound as absent, so the rule applied to every route and the
  limit to none; the DataFactory sample itself did this and silently applied its rule
  to every route. *Check:* the startup and reload logs for the refusal; *change:* write
  `Route` as a single value, one rule per route.
- **Configured claim-name lists replace the defaults instead of extending them.** A
  configured `ClientClaimNames` or `ScopeClaimNames` list is now the only list
  consulted, so an excluded claim stays excluded. *Check:* which claims a token is read
  through; *change:* nothing, unless you relied on the defaults leaking in.
- **Token client ids are matched case-sensitively.** A case variant of a listed id no
  longer matches; Entra emits them lowercase and a loose match would hand one caller's
  token to another that differs only in case. *Check:* the client ids you list;
  *change:* list them exactly as the identity provider emits them.
- **Caller authentication is always registered.** A host started with no callers stayed
  open after a reload added them; the stage is now registered from the first request.
  With no callers configured, requests pass through and tag anonymously exactly as
  before. *Check:* nothing on a host without callers; *change:* nothing.
- **Upgrade requests are refused while scrubbing is on.** A WebSocket or other upgrade
  carries the request governance, but its frames are not scrubbed, so the proxy refuses
  the upgrade with `403 credprox.upgrade_refused` rather than silently leaving the
  frames unredacted. *Check:* WebSocket routes with scrubbing on; *change:* turn
  scrubbing off on a route that must carry upgrades, or keep the socket uncredentialed.
- **`_method` is refused on credentialed routes.** A method override on a route that
  attaches a credential ran a method the allow-list had not admitted. *Check:* any
  client that sends `_method` to a credentialed route; *change:* use the real method.
- **A broken reload section holds the whole reload.** A configuration section that
  fails to bind no longer lets the rest of the reload through: the previous
  configuration keeps serving until the section is clean. *Check:* the reload logs for
  the hold; *change:* fix the section.
- **Token clients keep no cookie jar.** A cookie shared across credentials or
  partitions let one caller's session answer another's token fetch; both the
  connection-scoped and the shared token clients now disable cookies. *Check:* nothing
  on well-behaved vendors; *change:* nothing.
- **The default `ITokenCache.TryInvalidate` is conservative.** A cache that cannot say
  whether the rejected entry still holds its value no longer force-drops it on every
  401. *Check:* 401 storms on custom caches; *change:* nothing.
- **New problem codes.** The audit streams added codes for the refusals above; the
  error catalogue lists them. *Check:* clients that switch on `code`; *change:* handle
  the new codes.

## 0.21 → 0.22: problem documents, stricter inputs, and safer credential handling

No public API is removed and no configuration key is renamed. The items below change
what a working setup sees at run time, and a few refuse configuration that used to
bind silently.

Every `application/problem+json` body CredProx writes now carries `code` and the other
extension members (`authorize_url`, `vendor_detail`, `response_class`, …) at the top
level, beside `type`, `title` and `status`, as RFC 9457 §3.2 and the docs describe. A
client that read `problem.extensions.code` must read `problem.code`; nothing else in
the body changes.

- **A bare number is no longer accepted for a TimeSpan setting.** .NET reads `"60"` as
  60 days, so startup (and a credential reload) now refuses a bare whole number and
  names the key, the value and the fix: write an explicit TimeSpan such as `00:01:00`,
  or `1.00:00:00` for one day. This covers caller `Limits:Interval` (top level and per
  cluster) and every TimeSpan option under `CredProx:Throttling`, `CredProx:Resilience`,
  `CredProx:Health`, `CredProx:Audit`, `CredProx:CallerToken` and the credential
  sections. *Check:* the startup logs for the new refusal; *change:* rewrite the value
  as an explicit TimeSpan.
- **An invalid caller token now gives 401, not the next authenticator.** A bearer token
  with a bad signature, the wrong audience or an expired lifetime used to count as no
  credential, so the next registered caller authenticator was asked. It now ends in
  `401 credprox.caller_unauthenticated`, and the warning log names the reason
  `invalid`. *Check:* 401 rates on routes with a caller-token authenticator; *change:*
  nothing, unless you relied on the fallback.
- **A caller allow-list written as a single value is refused.** `Operations`, an
  `Operations` entry, its `Methods` or `Paths`, `Limits`, `Limits:Clusters` or a
  `Limits:Clusters` entry written as one string (for example `"Paths": "/v1/reports/*"`)
  used to bind as an empty list, which means no restriction. Startup and live reload now
  refuse it with an error naming the key. *Check:* the startup logs; *change:* write the
  value as a list or a block.
- **Scrubbed routes narrow the request headers that could steer the response.** On a
  route that attaches a credential, with scrubbing on, the caller's `Accept-Encoding` is
  narrowed to `gzip`, `deflate`, `br` and `identity`, its `Accept-Charset` to the charsets
  the scrubber reads, and `Range` and `If-Range` are removed. A caller can no longer ask
  for an encoding or charset the scrubber forwards unread, or fetch a reflected credential
  in pieces. `Accept` is not narrowed. *Check:* nothing to change on well-behaved
  clients; *change:* if you depended on `Range` on a scrubbed route, move the range logic
  to the vendor side.
- **`deflate` response bodies are read as zlib.** HTTP's `deflate` content coding is the
  zlib format, but the scrubber and the error normaliser read it as raw deflate, so a real
  `deflate` body failed mid-response instead of being scrubbed. It now decodes, is scrubbed
  and is forwarded decompressed like `gzip` and `br`. *Check:* routes whose vendor answers
  `Content-Encoding: deflate`; *change:* nothing.
- **A delegated caller token gets its client's scopes, not the user's app roles.** Microsoft
  Entra puts the signed-in user's app roles in `roles` on delegated tokens next to `scp`.
  With the default `CallerToken:ScopeClaimNames` order, `roles` won, so a client
  application consented only for some scopes was granted the operations its user's roles
  named. A delegated scope claim (`scp` or `scope`) now wins whatever its position in
  `ScopeClaimNames`; tokens without one still read `roles`. *Check:* the operations a
  delegated caller may run; *change:* nothing, unless you relied on the user's roles.
- **Credential-endpoint responses are read through a 64 KiB bound.** Token, login,
  exchange, discovery and key-set responses were buffered whole, so an endpoint could make
  each acquisition allocate up to 2 GB. A larger body, declared or streamed, is now refused
  before it is buffered. *Check:* the acquisition logs for a refused body; *change:* if a
  vendor legitimately answers larger, it is not a token endpoint shape CredProx expects.
- **Refresh-on-401 has a 30-second cool-down.** An upstream 401 drops the cached token
  only if it still holds the value the rejected request carried, and one credential and
  partition is force-refreshed at most once every 30 seconds. Inside that window a 401 on
  the current token goes back to the caller without a fetch or a retry. *Check:* token
  fetch counts under 401 storms; *change:* nothing.
- **A vendor 429 on one partition no longer pauses the other partitions.** With
  `PauseOnVendorThrottle`, a vendor 429 with `Retry-After` paused the whole cluster for
  every caller. A request with an admitted partition now pauses only its route's credential
  and that partition on the cluster; other partitions and credentials keep flowing.
  Unpartitioned traffic shares one vendor quota and still pauses the cluster's unpartitioned
  traffic as before. *Check:* pause behaviour on multi-partition clusters; *change:*
  nothing.

## 0.20 → 0.21: stricter startup checks and safer reloads

No public API is removed and no configuration key is renamed. A configuration that
started on 0.20 can refuse to start on 0.21 only through the stricter checks below; the
error names the key. The other items change what a working setup sees at run time.

- **One token-lifetime rule for every token provider** (`OAuthClientCredentials`,
  `TokenExchange`, `JwtAssertion` and the Azure `TokenCredential` type). A lifetime over
  24 hours is capped at 24 hours with one warning per credential; for Azure that means a
  token whose `ExpiresOn` is more than a day out is fetched again after a day. An
  `expires_in` of `0` or an empty string now logs one warning per credential and uses
  `DefaultLifetime` (`TokenExchange` and `JwtAssertion` used to do so silently). A
  negative, non-finite, thousands-grouped or non-numeric value is rejected. *Check:* the
  logs after upgrading for the new lifetime warnings. *Change:* if one appears, fix the
  vendor field or set `ExpiresInField` to the field that carries the lifetime; nothing
  is needed if the defaults suit you.
- **With a custom `ISecretSource`, configuration reloads now reach every registry.**
  Destination, connection and credential edits used to wait for a restart when the host
  registered its own secret source; they now apply on the next configuration reload, like
  caller and kill-switch edits. *Check:* that edits you make to a running host's
  configuration are ones you want live. Hosts on the default source are unaffected.
- **Unknown keys under `CredProx:CallerAuth` and `CredProx:CallerToken`** are now reported
  all at once in the same wording as every other section, instead of stopping at the
  first. The check is also stricter: a nested block under a single-value key (for example
  `CredProx:CallerToken:Authority:Foo`) and a non-index key inside `ClientClaimNames` or
  `ScopeClaimNames` now refuse startup instead of being ignored. *Change:* remove or
  correct the keys the error lists.
- **`CredProx:CallerToken` reports every invalid value at once.** A missing `Authority`
  or `Audience`, `RequireHttpsMetadata: false` with a non-loopback `Authority`, and an
  unusable `MaxTokenAge` come back together in one startup error. Nothing to change unless
  you match on the error text; each message is the same as before.
- **Metering skips token usage on responses that are still compressed.** When a metered
  response carries a `Content-Encoding` (gzip, br, zstd and so on), the request and its
  bytes are counted but its tokens are not, and one warning names the route. This happens
  when nothing decoded the body first (scrubbing off, or nothing to scrub); before, the
  usage reader failed on it without a word. *Check:* the logs for that warning;
  *change:* if you need token counts on that route, have the vendor answer uncompressed.
- **Anthropic streams take output tokens only from `message_delta`.** A stream that was
  cut off, or whose usage arrived past `CredProx:Metering:MaxUsageParseBytes`, now
  records its input tokens and no output tokens instead of the placeholder from
  `message_start` (usually 1). Output token totals can drop slightly for such streams.
- **`CredProx:Throttling:MaxQueueWait` bounds the whole wait.** Time spent waiting out a
  vendor pause now counts against it, so a request that used to wait nearly twice the
  bound is now rejected with 429 at the bound. *Check:* 429 rates on throttled routes
  that see vendor pauses; *change:* raise `MaxQueueWait` if you relied on the longer wait.
- **New option `CredProx:Health:ProbeTimeout`** (default 10 seconds, positive and at most
  49 days). A health probe that does not answer in time is reported Unhealthy ("the probe
  timed out") and the other probes still report. *Change:* raise it if a token endpoint
  you probe is legitimately slower than 10 seconds.
- **Time spans have an upper bound.** `CredProx:Throttling:Interval`, `MaxQueueWait` and
  `MaxPause` (top level and per cluster) and `CredProx:Health:ProbeInterval` are refused at
  startup above about 49.7 days, the longest span a .NET timer accepts. Such a value used
  to start and then fail every throttled request or the health loop. *Change:* lower it.
- **The configuration completeness hold covers two more cases.** A host
  `OnLoadException` handler that sets `context.Ignore = true` no longer lets a failed
  reload through: the failure is held and the previous configuration keeps serving until
  the next clean load. And deleting a required (`optional: false`) file that reloads on
  change now holds until the file is back and loaded, instead of rebinding without its
  entries. *Check:* if you replace configuration files by delete-then-write, expect the
  hold (and its log line) for the moment the file is missing; if you relied on `Ignore`
  to accept a broken file, fix the file instead.

## 0.19 → 0.20: behaviour fixes, one encoding you cannot opt out of

A release of edge-case fixes. Nothing is removed and nothing is retargeted; the
behaviour notes below are what a working setup can notice.

- **Basic client authentication now form-encodes its halves** (RFC 6749 §2.3.1): the
  client id and the client secret are form-encoded before the colon and the base64.
  A secret carrying `:`, `+` or `%` reaches a strict token endpoint intact; before,
  those characters went through raw. There is no option to keep the old encoding —
  if your secret contains one of those characters and your vendor accepted the raw
  form, the vendor now sees the encoded form and you may need to re-register it.
- **`DefaultLifetime` must be positive.** A zero or negative lifetime is refused at
  bind instead of minting an already-expired token. Check any programmatic options
  that set it to zero to mean "unset".
- **Caller and cluster `Limits:Interval` are capped at 366 days.** An interval above
  that is refused at bind; the window arithmetic no longer overflows.
- **A repeated partition header gives no partition.** If your host sends the same
  partition header twice, the request now runs unpartitioned instead of picking one.
- **HMAC signs the encoded outbound path.** If you verify the signature yourself off
  the decoded path, verify it off the encoded path instead.
- **The token cache keys on a bound-options fingerprint.** A reload that changes the
  endpoint, client or scope now refetches instead of serving the old token; expect
  one extra fetch per reload that changes those options.
- **Control characters in a fetched token are rejected** and the next call refetches;
  a vendor that echoes control characters now sees a 502 instead of a broken header.
- **Clock skew moves `iat` back without lengthening `exp`.** Assertions are shorter
  under a large skew than in 0.19; if you relied on the skew extending expiry, you
  no longer can.
- **A deleted login cookie (`Max-Age=0`) no longer wins its slot.**
- **Credential requests are disposed after sending.** If you held a credential
  request open expecting the connection to live, it no longer does.
- **The scrubber recognises short JSON escapes** (`\/`, `\"`, `\\`, the letter
  escapes) and catches a secret ending in a backslash; echoes that walked through
  undecoded in 0.19 are redacted now.
- **A token-endpoint timeout maps to 502** (`credprox.credential_unavailable`)
  instead of a bare 400.
- **The throttle window jumps a long idle spell** and **CR-only event streams are
  framed per event**; both are fixes to stalls, with no configuration.
- **Performance:** every caller-key route allocates 40 bytes less per request than in
  0.19.0.

## 0.18 → 0.19: three new limits, on by default

A dependency-and-bounds release. Three new limits are on by default and each answers
its overrun with the response its family already uses:

- `CredProx:Callers:<id>:Limits:MaxHeldInbound` bounds the inbound request windows one
  caller holds at once; the default is the larger of 256 and the caller's per-window
  budget, so a generous budget that streams long responses is not refused by the floor;
  the overrun answers `429 credprox.caller_throttled`.
- `CredProx:Throttling:MaxPauseWaiters` (default 256, per-cluster override available)
  bounds the callers waiting out a vendor pause; the overrun answers
  `429 credprox.throttled`.
- `CredProx:MaxAggregateBodyBytes` (default 256 MiB) bounds the measured request bytes in
  flight across the instance; the overrun answers `413`.

Raise any of them to suit a deployment; set 0 to disable a bound. No public API change
beyond the three additive option properties; nothing else is required to upgrade.

## 0.18.0 → 0.18.1: nothing required

A dependency patch: IdentityModel 8.26.0, Http.Resilience 10.11.1 / 11.1.0 per
framework, JwtBearer split per framework (10.0.16 / 11.0.1) and Azure.Core
1.65.1. No public API change, no retarget, no behaviour change; nothing is
required to upgrade.

## 0.17 → 0.18: nothing required

The packages now multi-target `net10.0` and `net11.0`: a .NET 11 app gets its own
build of every package, and a .NET 10 app keeps the build it has. The
Microsoft.Extensions dependency floors moved with the target they serve (the 10.0.x
line for `net10.0`, the 11.0.x line for `net11.0`), and the Azure.Core and
Azure.Identity pair moved together. Package metadata now names GravLabs as author,
company and copyright holder. No configuration key, no public API and no behavior
changed; nothing is required to upgrade.

## 0.16 → 0.17: nothing required

One opt-in was added; every existing configuration behaves exactly as before. A caller
may present its API key in a URL query parameter when
`CredProx:Callers:{id}:QueryParameterName` names the parameter — off by default, the
header stays the mechanism wherever both are present, and the parameter is stripped
from the outbound URL. The library surface is additive (`CallerDefinition.QueryParameterName`);
three new examples (`samples/PowerBI`, `samples/SaaSConnector`,
`samples/WorkloadIdentityFederation`) ship with offline smoke cells. Nothing is required.

## 0.15 → 0.16: startup refusals and fail-closed behaviour

No packages moved and nothing was renamed, so most hosts recompile clean. What
changed is what is accepted: some inputs a working 0.15.2 configuration could start
with now refuse startup or fail closed at run time. Each item matches an entry in
`CHANGELOG.md` `[0.16.0]`. After recompiling, start your host once with your real
configuration and run your request tests.

1. **A childless operations section now refuses startup.** Written as a single
   value, a null entry, or an empty object, it registers nothing and used to
   start and go silent at runtime; startup now refuses it and names the path.
   Write the leg's options as settings under it, or remove the key to leave
   that leg off.
2. **Matrix-parameter dot segments are refused by the path gate.** The gate
   strips `;parameter` from a segment before judging it, so a path like
   `/v1/..;x/admin` is refused exactly like `/v1/../admin`; a literal `a..;x`
   stays legal. A client that sent the disguised form now gets a refusal —
   fix the client; no knob reopens this.
3. **A cluster whose referenced connection cannot load fails closed.** When a
   cluster references a connection the live registry does not hold, the cluster
   client build is refused with a named error instead of building without its
   client certificate. Fix the connection entry or remove the reference; other
   clusters keep serving on their previous certificates through such a reload.
4. **The completeness hold.** When a watched JSON config file fails to load,
   CredProx now holds its last good registries, secrets, and (in the documented
   YARP shape) route table until that file loads successfully again — the next
   unrelated reload no longer rebinds against the partial file. A host that
   relied on an unrelated reload applying a half-written file sees a held
   state instead: one Error line per broken watched file and one Warning for
   the episode total. Keep settings that must survive a broken file in a file
   that loads; other consumers of the same file are not protected.
5. **Carried `credprox.*` caller claims are stripped.** A token that already
   carries CredProx's caller claim types no longer publishes them as part of
   the verified identity — only claims CredProx minted survive. Anything that
   forged caller claims inside a token it presented stops working; issue them
   through CredProx.
6. **Token client ids are honoured only from an accepted registry generation.**
   A refused rebind can no longer retarget which client ids belong to which
   caller. Nothing to do when client ids are registered through the documented
   configuration; a live config edit that the validators refuse now changes
   nothing.
7. **Persistent token caches re-mint once.** The exchanged-token cache key
   format changed (length-prefixed parts), so a host whose `ITokenCache`
   persists across the upgrade sees every delegated token re-minted once,
   after which caching resumes on the new keys (the CHANGELOG Known-issues
   entry). Budget one round of vendor calls per credential and partition.
8. **`DefaultCallerTokenMapper`'s three-argument constructor is obsolete.** It
   still compiles but ignores its `IConfiguration` argument; move to the
   two-argument constructor.
9. **Response trailers are scrubbed like response headers.** A credential a
   vendor echoes in an HTTP trailer no longer reaches an HTTP/2 caller. Names
   are not scrubbed, values only: judge scrub coverage knowing a secret in a
   header or trailer name still forwards.
10. **Two new knobs bound metering and cache memory.**
    `CredProx:Metering:MaxReportedTokensPerField` (default 100000000) refuses a
    single reported token field above the ceiling and counts it in
    `credprox.usage.rejected_reports`; `TokenCacheOptions.MaxTrackedKeys`
    (default 10 000, `0` disables the sweep) bounds the token cache's
    tracked-key table by sweeping only content-free entries. Nothing is
    required; set them when a deployment's dimensions need other ceilings.

## 0.14 → 0.15: the reshape (the one that needs work)

The packages are grouped by dependency
([ADR-0007](adr/0007-six-packages-one-entry-point.md)), and registration is one entry
plus one chained call per add-on package (`CHANGELOG.md` `[0.15.0]`). This is the shape
to write, also if you come from before 0.12:

| You use | Package | Call |
|---|---|---|
| core pipeline, `StaticKey`, `Hmac`, `LoginExchange`, caller keys | `CredProx` | `AddCredProx(builder.Configuration)`; the core features are driven by configuration |
| `OAuthClientCredentials`, `TokenExchange`, `JwtAssertion`, caller tokens | `CredProx.Identity` | `.AddIdentity()` chained on the entry |
| outbound throttling, resilience, health probes | `CredProx.Operations` | `.AddOperations()` chained on the entry; each feature reads its own section |
| the `TokenCredential` type | `CredProx.Azure` | `.AddAzure(credential)` chained on the entry |

Then:

1. **Package ids moved.** CredProx.CallerKeys, CredProx.Hmac and CredProx.LoginExchange
   (now in CredProx), CredProx.OAuth and CredProx.CallerTokens (now CredProx.Identity)
   and CredProx.AzureKeyVault (now CredProx.Azure) have been removed from the package
   registry; reference the replacement package instead. Because those versions are gone, a
   host that still references one of them cannot restore it on a clean machine or CI agent;
   switch to the replacement package before the next clean build.
2. **One entry, chained add-ons, no-arg hookup:** `AddCredProx(builder.Configuration)`,
   then `.AddIdentity()`, `.AddOperations()` and `.AddAzure(credential)` as needed, and
   `AddReverseProxy().…AddCredProx()` — no arguments; a no-arg call with no prior entry
   fails startup naming it. The granular `AddCredProx*` registrations that were public
   in 0.14 are internal now; the compiler points at the entry.
3. **Moved contracts are binary-breaking:** `ICallerStore` and `CallerKeyMatch` now
   live in `CredProx.Abstractions`; recompile against them.

## 0.13 → 0.14: two renamed config keys

Two credential keys were renamed and the old spelling refuses startup
(the `### Breaking (experimental API)` entries of `CHANGELOG.md` `[0.14.0]`):

1. `LoginExchange` session lifetime: `Lifetime` → `DefaultLifetime`.
2. `TokenExchange` accepted inbound audience: `Audience` → `InboundAudience`.

The other `Audience`/`Lifetime` keys — the `JwtAssertion`, `CallerToken` and
`OAuthClientCredentials` bags — keep their names.

## 0.12 → 0.13: no breaking changes; read two behaviour notes

There is no `### Breaking` section in 0.13.0. Two `### Changed` entries alter
behaviour (the `### Changed` entries of `CHANGELOG.md` `[0.13.0]`):

1. `CredProx:Health:Enabled=false` now means off: neither the probe loop nor the
   `credprox` health check is registered. A platform probe that counted on the
   check existing while disabled now fails — wire the check only where health is
   on.
2. Response features sharing a stage run after the secret scrubber regardless of
   registration order. A host that registered its own response feature before the
   scrubber now sees scrubbed bytes — which is the point.

And one `### Fixed` entry is an upgrade incentive: 0.12.0 shipped a caller-key
rebind gate that missed rotations arriving through upper-cased configuration
sources, so a rotated key kept working until restart. If you rotate caller keys,
0.13 is the fix — see [operations/credential-rotation.md](operations/credential-rotation.md) §2
(the matching `### Fixed` entry of `CHANGELOG.md` `[0.13.0]`). A per-request
allocation fix ships in the same release (the other `### Fixed` entry of that section).

## 0.11 → 0.12: the package split (the one that needs work)

0.12 moved features out of the single `CredProx` package into add-on packages
([ADR-0005](adr/0005-minimal-core-feature-packages.md); `CHANGELOG.md` `[0.12.0]`,
`### Breaking`). Configuration keys and credential `Type` values did not change. 0.15
regrouped the packages again; if you are going past 0.15, use the package table in the
0.14 → 0.15 section.

Expect three things:

1. **Startup fails naming a missing package** if you configure
   `CredProx:Throttling`, `CredProx:Resilience` or `CredProx:Health` without
   `CredProx.Operations`, a `CredProx:CallerToken` section without
   `CredProx.Identity`, or a caller under `CredProx:Callers` with no way to
   authenticate — keys from the core, caller tokens from `CredProx.Identity`, or
   your own `WithCallerAuthenticator<T>()`. That is fail-closed, both directions —
   fix the reference, do not delete the config to silence it.
2. **Moved types are binary-breaking**: recompile against the new assemblies.
   `CredProxAuth.CallerKeyScheme` / `CredProxAuth.CallerTokenScheme` are replaced
   by `CallerKeyOptions.Scheme` / `CallerTokenOptions.Scheme`; the `CallerKey`
   model type is gone; `CallerDefinition` no longer carries `Keys` or
   `TokenClientIds`.
3. Caller-key and caller-token validation now rides startup **and every
   configuration rebind** — a live edit that would have been ignored before can
   now keep the previous generation serving.

## 0.10 → 0.11, in one line

Recompile only: the caller contract surface collapsed to single constructors with
optional parameters (the `### Breaking` entries of `CHANGELOG.md` `[0.11.0]`). The one call-site edit is the
identity deconstruct: `var (callerId, keyId, clientId) = identity;`.

## Reading the next CHANGELOG entry

- `### Breaking`: removals and signature changes, each with its replacement and a
  migration line. Each of the six packages (`CredProx`, `CredProx.Abstractions`,
  `CredProx.Identity`, `CredProx.Operations`, `CredProx.Azure`, `CredProx.Testing`) has
  its own entry where it changed.
- `### Changed`: behaviour changes, like the two 0.13 notes above. Read every item even
  when your build is clean; these do not show up as build errors.
- `### Fixed`: check whether a workaround you wrote is no longer needed, like the 0.13
  caller-key rotation fix.
- Allocation notes: a change in measured bytes per request, not in behaviour. See
  [Benchmarks](benchmarks.md).
- After any upgrade: rebuild (moved types show up as compile errors), run your tests,
  and start your host once with your real configuration.

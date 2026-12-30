# Upgrading CredProx

Do-this steps for the version jumps you are actually on, plus how to read a future
CHANGELOG entry as an operator. CredProx is pre-1.0: a minor version may carry
breaking changes, and every one of them ships under a `### Breaking` heading with
its replacement — nothing breaks silently. Opt-in feature surfaces get their own
operator pages under `docs/operations/` — usage metering, for instance, is at
[operations/metrics.md](operations/metrics.md).

## 0.11 → 0.12: the package split (the one that needs work)

0.12 moved features out of the single `CredProx` package into small add-on
packages (ADR-0005, the `### Breaking` entries of the `## [0.12.0]` section in
`CHANGELOG.md`). Config keys and credential `Type`
values did not change. From 0.15 the packages group by dependency instead
(ADR-0007) and the setup is one entry plus one chained call per add-on package;
reaching 0.15 from before 0.12, this is the shape to write:

| You use | Add package | Add call |
|---|---|---|
| core pipeline, `StaticKey`, `Hmac`, `LoginExchange`, caller keys | `CredProx` | `AddCredProx(builder.Configuration)` — the core's own features are configuration-driven |
| `OAuthClientCredentials`, `TokenExchange`, `JwtAssertion`, caller tokens | `CredProx.Identity` | `.AddIdentity()` chained on the entry |
| outbound throttling, resilience, health probes | `CredProx.Operations` | `.AddOperations()` chained on the entry — each leg reads its own section |
| the `TokenCredential` type | `CredProx.Azure` | `.AddAzure(credential)` chained on the entry |

Then expect three things (same `### Breaking` entries of `CHANGELOG.md` `[0.12.0]`):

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

## 0.13 → 0.14: two renamed config keys

Two credential keys were renamed and the old spelling refuses startup
(the `### Breaking (experimental API)` entries of `CHANGELOG.md` `[0.14.0]`):

1. `LoginExchange` session lifetime: `Lifetime` → `DefaultLifetime`.
2. `TokenExchange` accepted inbound audience: `Audience` → `InboundAudience`.

The other `Audience`/`Lifetime` keys — the `JwtAssertion`, `CallerToken` and
`OAuthClientCredentials` bags — keep their names.

## 0.14 → 0.15: the reshape (the one that needs work)

The packages group by dependency (ADR-0007) and registration collapses to one
entry plus one chained call per add-on package (`CHANGELOG.md` `[0.15.0]`); the table
under 0.11 → 0.12 is that shape.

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

## 0.15 → 0.16: startup refusals and fail-closed behaviour

No packages moved and nothing was renamed, so most hosts recompile clean. What
changed is what is accepted: inputs a working 0.15.2 configuration could start
with now refuse startup or fail closed at runtime. Every line maps to a
`CHANGELOG.md` `[Unreleased]` entry; after recompiling, run your configuration's
startup path once and your request tests.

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

## 0.16 → 0.17: nothing required

One opt-in was added; every existing configuration behaves exactly as before. A caller
may present its API key in a URL query parameter when
`CredProx:Callers:{id}:QueryParameterName` names the parameter — off by default, the
header stays the mechanism wherever both are present, and the parameter is stripped
from the outbound URL. The library surface is additive (`CallerDefinition.QueryParameterName`);
three new examples (`samples/PowerBI`, `samples/SaaSConnector`,
`samples/WorkloadIdentityFederation`) ship with offline smoke cells. Nothing is required.

## 0.17 → 0.18: nothing required

The packages now multi-target `net10.0` and `net11.0`: a .NET 11 app gets its own
build of every package, and a .NET 10 app keeps the build it has. The
Microsoft.Extensions dependency floors moved with the target they serve (the 10.0.x
line for `net10.0`, the 11.0.x line for `net11.0`), and the Azure.Core and
Azure.Identity pair moved together. Package metadata now names GravLabs as author,
company and copyright holder. No configuration key, no public API and no behavior
changed; nothing is required to upgrade.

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
- **Performance:** every caller-key route allocates 40 B less per request than the
  0.19.0 baseline; the bench gate prices that delta.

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

## 0.10 → 0.11, in one line

Recompile only: the caller contract surface collapsed to single constructors with
optional parameters (the `### Breaking` entries of `CHANGELOG.md` `[0.11.0]`). The one call-site edit is the
identity deconstruct: `var (callerId, keyId, clientId) = identity;`.

## Reading the next CHANGELOG entry

- `### Breaking` — removals and signature changes with named replacements and a
  migration line. Every shipped package (six: core, Abstractions, Identity,
  Operations, Azure, Testing) gets its own entry where it changed.
- `### Changed` — behaviour shifts like the two 0.13 notes above. Read every
  bullet even when you compile clean; these do not surface as build errors.
- `### Fixed` — check whether a workaround you wrote is now the bug; 0.13's
  rotation gate is that shape.
- Allocation notes — the bench gate prices documented per-request deltas; a
  change there tells you the byte budget moved, not the behaviour.
- After any bump: rebuild (moved types surface as compile errors), run your test
  suite, and rebuild the samples path against the new packages — the samples
  consume packages exactly as a host does (`PUBLISHING.md` for the feed route).

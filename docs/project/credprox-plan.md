# CredProx — design record and milestone plan (through 0.8.2)

> **CredProx**: outbound credential and policy brokering for third-party APIs, built on YARP.
> Callers send requests without secrets. CredProx attaches the right credential, enforces the
> right policy, and forwards the request.

**What this document is:** the project's design record and milestone plan — decisions and
their reasons, milestone by milestone, from the 0.3 first release through the current
release (0.8.2). It is a record, not user guidance; start with the README.

Status: maintained through 0.8.2 · Source POC: the YARP extensions in `CoreApi/Yarp` and `CoreApi/Domain` of
`yarp-proxy-custom-extensions` (`CoreFuncs`, `AppHost` and `ServiceDefaults` are out of scope).

**Release strategy.** The earlier draft staged the work as 0.1 → 0.2 → 0.3. This plan goes
straight to the **0.3 feature set** for the first public release: the credential core, least
privilege and operations features, traffic shaping, more credential types, and the plugin
architecture with vendor presets and a testing kit. The three phases are kept as internal
milestones, each published as a preview to the machine-local package registry so the work gets used
before the public release (see §7).

---

## 1. Why this is worth releasing

This repo shows a pattern that keeps coming up in practice. Data pipelines, internal services and
increasingly AI agents need to call third-party APIs (ADP, Cayuse, Salesforce, Workday, ...). Each
vendor authenticates differently: OAuth client credentials, Basic-to-token exchange, client
certificates (mTLS), HMAC signatures. Today every consumer re-implements that logic and holds the
secrets.

A proxy that **brokers credentials on egress** gives you:
- Secrets live in one place (Key Vault or similar), never in consumers.
- One token cache per vendor instead of one per consumer, so fewer token calls and fewer
  rate-limit hits.
- Vendor quirks (environment hostnames, cert rotation, token lifetimes) are fixed once.
- One place for audit, throttling and least-privilege policy.

### Landscape

| Option | What it covers | Gap CredProx fills |
|---|---|---|
| YARP (`Yarp.ReverseProxy`) | Routing, transforms, health, LB, inbound rate limits / output cache / timeouts per route | No outbound-credential features; you hand-write transforms |
| Duende BFF (`Duende.Bff.Yarp`) | User/client token attachment on YARP routes | Built for the browser-BFF pattern, OIDC-centric, commercially licensed for most orgs. No mTLS-per-cluster, vendor login flows, HMAC, etc. |
| Duende.AccessTokenManagement | Client-credentials token caching for `HttpClient` | Not YARP-aware. CredProx can **use it as an optional token backend** rather than compete |
| Linbik.YARP | Per-service JWT injection, refresh tokens | Narrow (OAuth authorization-code / user tokens), thin docs |
| MuleSoft / Gravitee / Permit.io / agentgateway | Outbound OAuth / OBO / credential injection policies, agent egress brokering | Commercial gateway products, not an embeddable .NET library |

The commercial gateways ship "credential injection" and "credential brokering for AI agents"
as headline features (2025–2026). That shows real demand. Nothing open-source and embeddable
fills this space for .NET/YARP.

### Name

**CredProx**, short for credential proxy. "Cred" covers every credential type the library
handles (tokens, keys, certificates, signatures, logins), not just keys. Packages: `CredProx`
(core), `CredProx.AzureKeyVault`, and later `CredProx.Aws`, `CredProx.Duende`. Config section
`"CredProx"`, metadata keys `CredProx.*`.

Checked 2026-10-13: no NuGet package with this id, and no software product found by web search.
A trademark search has not been done. In physical security, "prox" also means proximity cards,
so the package description and tags (`yarp`, `reverse-proxy`, `oauth`, `credentials`) should make
the .NET context obvious.
The name deliberately avoids a `Yarp.` prefix: YARP is a Microsoft project, and a `Yarp.*` id
would read as official (and may conflict with prefix reservation).

Alternatives considered: *KeyProx* (rejected: Honeywell sells a "KeyProx" alarm keypad),
*KeyRelay*, *Proxeal*, *Proxenia*, *Attaché*.

---

## 2. Current-state findings (from the POC review)

These must be fixed or designed out in phase A:

| # | Finding | Location | Resolution |
|---|---|---|---|
| F1 | Failed token fetch is cached **with no expiry**, so one transient failure gives permanent 401s | `Context.cs` `GetAuthTokenAsync` | New token cache: negative TTL, single-flight, early refresh |
| F2 | `ITransformHandler` registered by **route id**, resolved by **cluster id** | `Abstractions.cs` / `Forwarder.cs` | Credentials bound to routes, connection settings bound to clusters, keyed explicitly |
| F3 | Client certs held in static dictionaries, never reloaded | `Context.cs` | `ISecretSource` with change tokens; rebuild client on rotation |
| F4 | `ITransformFactory` clashes with YARP's `Yarp.ReverseProxy.Transforms.Builder.ITransformFactory` | `Abstractions.cs` | Remove; use YARP's `ITransformProvider` |
| F5 | `ForwarderTransformHttpClientFactory` copies YARP's factory (~80 lines) | `Forwarder.cs` | Subclass `ForwarderHttpClientFactory` (public; `ConfigureHandler`/`WrapHandler` are virtual) |
| F6 | `X-API-Env` matched with `Mode: Contains`, then substituted into hostnames: a crafted header changes the host the proxy calls | `appsettings.json`, `cayuse.cs` | Destination templates accept **allow-listed values only**, as a library guarantee |
| F7 | Exception logged as `ex.InnerException` (loses the real error) | `Context.cs` | Fixed by rewrite |
| F8 | Heavy app-level deps (Web SDK, Azure.Identity, Microsoft.Identity.Web for cert loading) | `CoreApi.csproj` | Core depends only on `Yarp.ReverseProxy`; Azure in an add-on package |
| F9 | No tests, net9-only (support ends Nov 2026), no package metadata | — | See §5–§7 |

---

## 3. Architecture

### 3.1 Features and hooks

Every CredProx capability is a **feature**: a class that implements one or more of four hooks
YARP already exposes.

| Hook | YARP mechanism | Bound to |
|---|---|---|
| `IRequestFeature` | `ITransformProvider` → `AddRequestTransform` | Route |
| `IResponseFeature` | `ForwarderHttpClientFactory.WrapHandler` — a dispatcher at the end of the outbound pipeline, running the settled upstream response through the features **before YARP copies any byte to the caller** (a YARP response transform is too late: the headers are already copied by then — proved in M20) | Per proxied request |
| `IConnectionFeature` | `ForwarderHttpClientFactory.ConfigureHandler` | Cluster |
| `IPipelineFeature` | `ForwarderHttpClientFactory.WrapHandler` (`DelegatingHandler`) | Cluster |

Built-in features and user-written features register the same way, so the library stays small and
users can extend it without forking.

### 3.2 Configuration

YARP route/cluster `Metadata` is `Dictionary<string,string>`, which is flat and not suited to
structured options. So structured config lives in a `CredProx` section, and YARP metadata only
**references** it by name:

```jsonc
{
  "ReverseProxy": {
    "Routes": {
      "adp": {
        "ClusterId": "adp",
        "Match": { "Path": "/adp/{**catch-all}" },
        "Transforms": [{ "PathRemovePrefix": "/adp" }],
        "Metadata": { "CredProx.Credential": "adp" }
      },
      "cayuse": {
        "ClusterId": "cayuse",
        "Match": { "Path": "/cayuse/{**catch-all}" },
        "Metadata": { "CredProx.Credential": "cayuse", "CredProx.Destination": "cayuse" }
      }
    },
    "Clusters": {
      "adp":    { "Destinations": { "d1": { "Address": "https://api.adp.com" } },
                  "Metadata": { "CredProx.Connection": "adp" } },
      "cayuse": { "Destinations": { "d1": { "Address": "https://placeholder.invalid" } } }
    }
  },
  "CredProx": {
    "Credentials": {
      "adp": {
        "Type": "OAuthClientCredentials",
        "TokenEndpoint": "https://accounts.adp.com/auth/oauth/v2/token",
        "ClientAuthentication": "BasicHeader",
        "ClientId": "secret:adp-client-id",
        "ClientSecret": "secret:adp-client-secret",
        "Connection": "adp"                       // token call also uses the mTLS cert
      },
      "cayuse": {
        "Type": "LoginExchange",
        "Partition": { "From": "header:X-API-Env", "Allowed": ["uat", "app"] },
        "LoginEndpoint": "https://signin.{partition}.cayuse.com/basicauth?tenant_id={secret:cayuse-{partition}-tenantid}",
        "Method": "GET",
        "Basic": { "User": "secret:cayuse-{partition}-user", "Password": "secret:cayuse-{partition}-pass" },
        "Response": "RawBody",
        "DefaultLifetime": "00:55:00"
      }
    },
    "Destinations": {
      "cayuse": { "Template": "https://target.{partition}.cayuse.com", "Partition": "header:X-API-Env",
                  "Allowed": ["uat", "app"], "StripHeader": true }
    },
    "Connections": {
      "adp": { "ClientCertificate": "secret:adp-auth-cert" }
    },
    "InboundKeyHeader": "X-API-Key"            // always stripped before forwarding
  }
}
```

The ADP and Cayuse integrations become **pure configuration**. No vendor C# code remains.

### 3.3 Core components

- **`ISecretSource`**: resolves `secret:<name>` references. Core ships `ConfigurationSecretSource`
  (covers env vars, user-secrets, and Key Vault via the existing config provider) with change-token
  reload. `CredProx.AzureKeyVault` adds a direct `SecretClient` source with tag filtering (the
  current `PrefixKeyVaultSecretManager` behaviour).
- **`ITokenCache`**: keyed by `(credential, partition)`. Behaviour:
  single-flight per key (concurrent requests share one fetch), refresh at 80% of lifetime or
  `expires_in − skew`, **negative cache of ~5–30 s** on failure, `Invalidate(key)` for
  refresh-on-401. Default in-memory; interface allows a distributed implementation later.
- **`ICredentialProvider`**: produces what to attach (header, query, or signature) for a request.
  Built-in implementations are listed in §4.
- **`CredProxForwarderHttpClientFactory : ForwarderHttpClientFactory`**: applies
  `IConnectionFeature`s in `ConfigureHandler` and composes `IPipelineFeature`s in `WrapHandler`.
  Client certs are rebuilt when the secret changes. YARP recreates the client when
  `CanReuseOldClient` returns false, so a version stamp is added to that check.
- **Validation**: on startup, every `CredProx.*` metadata reference must resolve to a defined
  feature, and every `secret:` reference must resolve (optionally lazily, with a warning). Failures
  throw `OptionsValidationException`. Unknown keys under a credential section are rejected at bind
  time (startup and reload), naming the credential and key; the allowed keys are that type's
  options properties, derived by reflection, so plugin credential types declare their own keys (M16).
  The same rule covers the remaining sections (M17): `CredProx:Destinations` and
  `CredProx:Connections` reject unknown keys at startup and reload; `CredProx:Audit`,
  `CredProx:Health`, `CredProx:Throttling` and `CredProx:Resilience` reject them eagerly at
  startup (their options are one-shot); at the `CredProx` root a misspelled option or a whole
  section name is rejected, so a typo can never silently disable a feature. Cluster entries in
  the throttling/resilience dictionaries are checked against their options type; cluster names
  stay user-defined. List entries must be indexed (M18): a non-index child inside a scalar
  list (`Allowed:oops = prod`) or a block under an index is rejected like an unknown key,
  since the binder reads only indices there; and the kill-switch section (M18, §8.4) is
  guarded by the same rule — a switch silently unarmed by a typo is the failure it exists
  to prevent.
- **Diagnostics**: `ActivitySource` + `Meter` named `CredProx`. Counters for token fetch
  success/failure and cache hit/miss; histogram for token fetch latency. Never log secret values.

### 3.4 Failure semantics

| Situation | Response to caller | Notes |
|---|---|---|
| Credential cannot be obtained | `502` + `ProblemDetails` (`credprox.credential_unavailable`) | Not 401: the *caller* is authenticated, the *proxy* failed upstream. Request is not forwarded |
| Partition value not allowed | `400` (`credprox.partition_not_allowed`) | Never forwarded |
| Upstream returns 401 with a cached token | Invalidate, refetch, retry **once** (idempotent methods, or bodies ≤ buffer limit) | Configurable; off for non-idempotent by default |

Short-circuiting from a request transform will be covered by integration tests against YARP 2.3.
The POC sets `Response.StatusCode` and relies on YARP skipping the forward, which needs a test to confirm.

Additional failure responses (0.3 features and later additions, each row tagged):

| Situation | Response to caller |
|---|---|
| Missing or invalid inbound API key | `401` (`credprox.caller_unauthenticated`) |
| Caller not allowed this route / method / path | `403` (`credprox.operation_not_allowed`) |
| Outbound throttle queue full or wait exceeded | `429` with `Retry-After` (`credprox.throttled`) |
| Circuit open for a cluster | `503` (`credprox.upstream_unavailable`) |
| Upstream attempt timeout exhausted | `504` (`credprox.upstream_timeout`) |
| Body larger than the signing buffer limit | `413` (`credprox.body_too_large_to_sign`) |
| No inbound user token on a token-exchange route (M14) | `401` (`credprox.inbound_token_missing`) |
| Inbound user token fails validation (M14) | `401` (`credprox.inbound_token_invalid`) |
| Provider signals the user has not consented yet (M19) | `401` (`credprox.consent_required`; `authorize_url` extension member when the provider's URL is an absolute http(s) URL without credentials) — distinct from the generic 502: consent is a next step, not a broken credential |

### 3.5 Plugin architecture

The feature model in §3.1 is opened up as a deliberate, documented plugin contract. Every
built-in feature is written against the same public API that third parties use.

**Levels supported**

| Level | Mechanism | Supported |
|---|---|---|
| Code plugins | Public interfaces registered explicitly in DI: `.AddCredProx().AddCredentialType<T, TOptions>("Name")` | Yes |
| Plugin packages | NuGet packages that register code plugins: `CredProx.AzureKeyVault`, `CredProx.Aws` (later), community packages | Yes |
| Config-only presets | A vendor preset is a JSON fragment (token endpoint, client auth style, lifetime defaults, required secrets) referenced by name: `"Preset": "acme-oauth"` | Yes |
| Runtime assembly loading | Drop-in DLLs via `AssemblyLoadContext` | **No.** Auto-loading code in a process that holds every secret is an attack surface |
| Out-of-process plugins | Webhooks, sidecars, WASM | **No.** Adds latency and moves secrets across a boundary |

**Plugin points**

| Plugin point | Interface | Built-ins |
|---|---|---|
| Credential type | `ICredentialProvider<TOptions>` | OAuthClientCredentials, LoginExchange, StaticKey, TokenCredential, JwtAssertion, Hmac |
| Secret source | `ISecretSource` | Configuration, Azure Key Vault |
| Partition source | `IPartitionSource` | `header:`, `claim:`, `caller:`, `route:` |
| Caller authentication | ASP.NET Core `AuthenticationHandler` + `ICallerStore` | API keys from config / secret source |
| Token cache backend | `ITokenCache` | In-memory |
| Request / response feature | `IRequestFeature` / `IResponseFeature` | Header hygiene, operation allow-lists; response secret scrubbing (M20, §8.2); vendor error normalisation (M24, §8.5) |
| Outbound pipeline | `IPipelineFeature` | Throttling, resilience, audit |
| Audit sink | `IAuditSink` | `ILogger`, OpenTelemetry logs |
| Health probe | `ICredentialHealthProbe` | Token fetch probe, certificate expiry probe |
| Preset source | `IPresetSource` | Presets from configuration (`CredProx:Presets`), custom sources |

**Design rules**

1. **`CredProx.Abstractions` package.** Plugin authors depend on a small contract, not core
   internals. `PackageValidation` guards it from accidental breaking changes.
2. **Dogfooding.** Every built-in is implemented through the public plugin API. If a built-in
   needs something private, the contract is incomplete.
3. **Explicit stages.** Request processing runs in fixed stages: *authenticate caller → authorize
   operation → resolve destination → shape headers → attach credential → sign → pipeline
   (throttle, resilience, audit) → send*, and the response gets its own stage, *shape response*
   (M20, §8.2), running at the end of the outbound pipeline before anything is copied to the
   caller. Plugins declare their stage; core enforces the order.
   Signing must run after every other change to the request or signatures break.
4. **Secret scoping.** A plugin receives an `ISecretAccessor` limited to the `secret:` references
   in *its own* configuration, so a buggy plugin cannot read another integration's secrets
   through the accessor. This is scoping, not isolation: plugins run in the host's process with
   the host's trust, so a malicious plugin is inside the trust boundary. Register only plugins
   you would trust with every secret the host can reach.
5. **Typed, validated options.** Each plugin declares an options class; core binds it from
   `CredProx:Credentials:<name>` (or the matching section) and runs `IValidateOptions` at startup.
6. **Explicit registration only.** No assembly scanning. What runs is exactly what the host registered.
7. **Experimental until 1.0.** Plugin interfaces carry `[Experimental("CREDPROX001")]` so authors
   can build on them while the contract can still change. The marker is removed at 1.0.

**Testing kit (`CredProx.Testing`).** A fake token server, fake upstream, captured log sink, and
conformance base classes such as `CredentialProviderConformanceTests<TProvider, TOptions>`. A
plugin author who inherits the base class automatically gets the token-cache, failure-mode,
refresh-on-401 and no-secret-in-logs checks from §5.2. Built-ins run the same conformance suites.

**Vendor presets.** Presets are data, so community contributions need no code review of
executable logic. A preset is validated like any other options object and can be overridden
field by field. Since 0.4.0 the library ships **no built-in vendor presets**: every vendor's
full setup lives in its own sample (§6), and a preset is a distribution choice on top of that —
`CredProx:Presets:<name>` in the host's config or a custom `IPresetSource`. A config that names
one of the removed built-ins fails at startup with an error pointing at the matching sample.

### 3.6 Delegated credentials: token exchange (M14 design)

**Status: APPROVED 2026-10-17** — all four open decisions as recommended;
one correction applied (Rfc8693 sends `subject_token`/`subject_token_type`, not `assertion`).
Implementation is M14, gated behind M14a
(the caller allow-list fail-closed fix). §8.1 has listed this feature since the first-release
analysis; this section is its design.

**Purpose.** Every credential so far is a *machine* credential: it authenticates CredProx
itself. A delegated credential authenticates the **user behind the request**: the caller
presents the user's token, CredProx exchanges it at the identity provider (IdP) for a
downstream token scoped to that user, caches it per user, and attaches it. The apps still
never hold vendor secrets — and now they never hold the user's downstream token either.

**One type, one shape.** A `TokenExchange` credential type with a `Mode` property, following
the `JwtAssertion` precedent (one type, wire-shape enum):

- `Rfc8693` (default, and the only member since M27) — generic RFC 8693 token exchange:
  `grant_type=urn:ietf:params:oauth:grant-type:token-exchange`, the inbound token sent as
  `subject_token` with `subject_token_type` (default
  `urn:ietf:params:oauth:token-type:access_token`), optional `scope`, `audience`
  (the RFC 8693 §2.1 parameter name — corrected during E14 against real Keycloak; the
  design draft had `aud`), `requested_token_type`, `issued_token_type`, `act`. Keycloak
  and most standards-following IdPs speak this.

*Removed in M27 (decision 2026-11-03, ADR-0002): `EntraObo`, Microsoft's
on-behalf-of profile (jwt-bearer URN, `assertion`, `requested_token_use=on_behalf_of`).
The `Mode` enum stays so existing `Mode: Rfc8693` config keeps binding; naming the
removed mode fails loudly at startup binding. The single-vendor profile added no
capability the config knobs could not express — a custom `ICredentialProvider` is the
documented migration path.*

The exchange POSTs a form to `TokenEndpoint` with client authentication as a Basic header or
`client_secret_post` — the same client-auth choice as `OAuthClientCredentials` — and parse the
response with the same configurable field names (`access_token` / `expires_in` defaults). The
mode only sets wire defaults; every parameter stays overridable in config, so a vendor that
deviates from the shape remains a config change, not a code change. `TokenEndpoint`,
`Authority` and friends accept the §3.2 template forms (`{partition}` allowed — one credential
can serve per-environment IdPs).

**Inbound token validation — CredProx validates, and audience is mandatory.** The provider
must derive a **non-forgeable user subject** (it keys the cache, below). Taking `sub` from an
unvalidated token lets anyone forge `sub=victim` and poison the victim's cache entry
(negative-cache DoS: the victim's later requests get a cached failure without an IdP call).
So validation — signature, issuer, audience, lifetime — runs **before** the subject is
trusted. The inbound audience is required config, not optional: without it any token the same issuer
minted for any other client becomes exchangeable (token confusion).

- Config: `Authority` (OIDC discovery) **or** explicit `Issuer` + `JwksUri`; `InboundAudience`
  required; `SubjectClaim` default `sub`; `ClockSkew` default five minutes (the JwtBearer
  convention). JWKS is fetched lazily and cached, refreshed on unknown `kid` (the shape
  JwtBearer's configuration manager uses). `RequireHttpsMetadata` default **`true`**
  (M31, ADR-0003 — the JwtBearer contract): the key material that validates inbound tokens
  is fetched over https; a plain-http private IdP must set it `false` explicitly, since
  over http an on-path attacker can swap the keys and forge an inbound token. Startup
  refuses http `Authority`/`JwksUri` unless opted out; runtime fetches fail closed the
  same way.
- Missing inbound `Authorization` → `401 credprox.inbound_token_missing`; failed validation →
  `401 credprox.inbound_token_invalid` naming only the failure kind (expired / signature /
  audience / issuer) — never the token value. Neither is forwarded; neither reaches the IdP.
- **Dependency decision:** validating RS256/ES256 in core means
  `Microsoft.IdentityModel.Protocols.OpenIdConnect` — the first non-`Microsoft.Extensions.*`
  core dependency beyond YARP (§7), and a deliberate reversal of the `JwtAssertionProvider`
  stance "deliberately not a general JWT library": *signing* a fixed claim set is small,
  *validating* against rotating JWKS is the crypto surface the plan avoids rolling.
  Alternatives considered and rejected: trusting the host's authenticated `ClaimsPrincipal`
  (zero dependency, but the security property then rests on the host's JwtBearer being
  configured with audience validation — which CredProx cannot verify; §9 requires the safe
  path to be the default), and hand-rolled JWKS validation (rejected: exactly the audited-
  crypto category). `HostPrincipal` trust stays a §8 candidate if a real host asks.

**Cache key and lifetime.** The exchanged token is cached per **user**: the provider passes a
combined partition component to the existing `ITokenCache` —
`p:<len>:<partition>|u:<len>:<subject>`,
each field length-prefixed so a partition or subject that itself contains `|u:` cannot re-split
into another pair's key (the `p:` part omitted for unpartitioned credentials) — so the key is
`(credential, partition + subject)` and single-flight, early refresh and negative caching all
apply per user with **no cache-backend contract change**. The raw inbound token is never a key
component (it changes on every refresh — the cache would thrash). The subject is an identifier
like the caller id, not a secret: the combined key may appear in diagnostics; token values may
not. Lifetime: the exchanged token is cached until its own `expires_in − skew` (existing
`TokenCacheOptions`); exchange failures cache only for the negative TTL. A cached downstream
token can outlive the caller's inbound token — the standard delegated-exchange trade-off; the window is the
IdP's downstream-token lifetime, documented rather than configurable.

**How the provider receives the inbound token (the contract crux).**
`ICredentialProvider.GetCredentialAsync` gets a `CredentialRequestContext` — today only
`CredentialName` + `Partition`, no request access; its own remarks anticipate this extension
("Init-only properties so later milestones can add context"). M14 adds two members:

- `InboundToken` (init, nullable) — the bearer token from the inbound `Authorization` header,
  populated by `CredentialAttachFeature` **only** for credentials whose options declare a
  marker interface (`IRequiresInboundToken`, alongside `IHasAttachment`). This extends the
  §3.5 rule-4 secret-scoping principle to request-borne secrets: providers that do not
  declare the need never see it. Documented as a secret: never logged, never expanded into
  `{partition}` templates, never a cache key component.
- `CachePartition` (get/set, nullable) — the provider records the effective cache partition it
  used; the attach feature's refresh-on-401 invalidate currently targets
  `(credential, partition)` and will target `CachePartition ?? Partition`, so a 401 from the
  downstream drops the right **per-user** entry. Default `null` keeps today's behaviour for
  every existing provider.

No new plugin interface, no `HttpContext` handed to providers, no breaking signature change.

**Failure semantics.** Added to the §3.4 table above: missing/invalid inbound token → 401
(the *caller's* token is the problem — distinct from §3.4's 502, which is the *proxy* failing
upstream). Exchange endpoint failures — unreachable, 5xx, `invalid_grant` — stay
`502 credprox.credential_unavailable` per §3.4 with negative caching only. A downstream 401 on
a cached exchanged token runs the existing refresh-on-401: invalidate the per-user key,
re-exchange with the same request's inbound token, retry once.

**Interaction with caller keys and allow-lists: orthogonal, no change.** Caller authentication
(Stage `AuthenticateCaller`) answers *which app* — keys, operation allow-lists, throttling,
audit. The exchange (Stage `AttachCredential`) answers *which user*. A caller key is still
required on routes that require one, and the allow-list gates the route before any IdP call
happens. Audit gains the user subject (an identifier, like caller id — never the token). E14
demonstrates both identities on one request.

**Header hygiene.** The exchange credential attaches to `Authorization` (like `JwtAssertion`),
and the attacher's replace-not-merge rule already guarantees the inbound user token never
reaches the downstream. If a future vendor needs the exchanged token in some other header,
hygiene must strip the inbound `Authorization` first — noted, not built (YAGNI).

**Required tests (§5.2 style — becomes a "Token exchange" row at implementation).**

| Area | Cases |
|---|---|
| Wire shape | exact form fields asserted: token-exchange URN + `subject_token` + `subject_token_type` + client auth; parameter and field-name overrides work; a removed `Mode: EntraObo` config fails binding at startup (M27) |
| Inbound validation | bad signature, expired, wrong audience, wrong issuer, `alg=none` → 401 each, **no IdP call, no cache entry**; valid token → exchange proceeds |
| Cross-user isolation | two users concurrently → separate cache entries, each served only its own token (property test, interleaved); a forged `sub` cannot poison another user's key (validation fails before keying) |
| Single-flight | 100 concurrent same-user requests → one exchange call; different users' exchanges do not block each other |
| Failure paths | missing inbound → `401 inbound_token_missing`; exchange 5xx / unreachable / `invalid_grant` → 502, cached only for the negative TTL; refresh-on-401 invalidates the per-user key and re-exchanges once |
| Hygiene and leak | inbound token and exchanged token never appear in logs or audit (scan every captured line); the downstream sees only the exchanged token (validating stub asserts the audience) |
| Config validation | missing `InboundAudience`, missing `Authority`/`Issuer`+`JwksUri`, unknown `Mode` → one clear startup error each |
| Conformance | the built-in passes `CredentialProviderConformanceTests` like every other type |

**Example E14 `samples/TokenExchange`** (offline, Docker — the E2/E7 precedent): a Keycloak
realm with a frontend client (a test user obtains an inbound token via direct grant) and a
downstream client; CredProx runs `TokenExchange` in `Rfc8693` mode to exchange the user token
for a downstream-audience token; a protected downstream API validates its own audience and
echoes the subject. Smoke: user A and user B each receive **their own** downstream token
(proves the per-user cache end to end); a forged inbound token → 401 with no IdP hit; the
caller API key is still required and the allow-list still gates the route; the downstream never
sees the inbound token. Ports: proxy 5092, Keycloak 5094 (5093 is E7's). README ends with the
usual one-request trace.

**Adversarial pass (before M14 closes, per the team's security-milestone rule).** Cross-user
cache leakage; token confusion/audience (tokens minted for other clients or audiences rejected
before any exchange); replay (bearer replay is inherent to the model — CredProx neither
worsens nor claims to fix it; DPoP stays the §8.1 answer); header leakage (inbound token never
forwarded, never logged); negative-cache poisoning via forged subject (validation precedes
keying).

**Open decisions.**

1. **Core dependency:** add `Microsoft.IdentityModel.Protocols.OpenIdConnect` (recommended) —
   vs host-principal trust (rejected: safe path not default) — vs hand-rolled JWKS validation
   (rejected: rolled crypto).
2. **Cache key:** combined partition string + `CachePartition` write-back (recommended; no
   cache-backend break) — vs a third key component on `ITokenCache` (cleaner model, breaks
   every cache backend pre-1.0 for one built-in's need).
3. **E14 runtime:** Keycloak token exchange (recommended; honest exchange, E2/E7 precedent) —
   vs an in-process IdP stub signing test keys (no Docker, more stub code to trust).
4. **Validation-failure status:** 401 (recommended — the caller's token is the problem) — vs
   502 per the generic credential row. Exchange-endpoint failures are 502 either way.

### 3.7 Per-caller budgets (M15 design)

Approved 2026-10-17 ("add per-app limits after M14"). Today throttling is per-cluster
only (§3.3, `ThrottleOptions.Clusters`): one chatty app can exhaust a shared upstream for
everyone (the E13 AI-gateway case). M15 gives each **caller** its own request budget,
alongside — not replacing — the per-cluster limit.

**Config shape** (on the caller, `CredProx:Callers:<id>`; opt-in like the allow-list — absent
means unlimited):

```json
"Limits": {
  "PermitsPerInterval": 100,
  "Interval": "00:01:00",
  "Clusters": {
    "openai": { "PermitsPerInterval": 10, "Interval": "00:00:10" }
  }
}
```

A `Clusters:<id>` entry **replaces** the caller default for that cluster (override, not
additive). `PermitsPerInterval: 0` disables. Validation at startup and reload: positive
`Interval` when permits are set; and the new keys go through the M14a unknown-key rejection —
`Limits` joins `CallerLevelKeys` in `CallerBinder` with its own allow-lists for the entry and
`Clusters` levels, so a typo in a budget fails closed, never silently unlimited.

**Where it runs:** a new request feature `CallerBudgetFeature` at a new stage
`Stage.ApplyCallerBudget = 25` — after `AuthorizeOperation` (a blocked operation never
consumes budget) and after `ResolveDestination` (the per-cluster override keys on the
resolved cluster), before `ShapeHeaders`/`AttachCredential` (a rejected request never touches
a token endpoint or the upstream, §3.4). The `Stage` addition is additive to Abstractions
(pre-1.0; contract tests updated). Implementation checkpoint: the resolved cluster id must be
on the request state after `ResolveDestination`; if it is not yet published there, the feature
reads the YARP destination feature.

**How the two limits combine:** two independent gates in order — caller budget (inbound, per
caller × cluster) answers first with `429 credprox.caller_throttled`; the cluster throttle
(outbound, per cluster, with its queue and vendor-pause logic) still answers second with
`429 credprox.throttled`. A request can pass its budget and still be cluster-throttled; that
is the point — the budget protects other callers from this one, the cluster limit protects
the vendor from all of them. Distinct problem codes so callers can tell which limit they hit.

**Mechanics:** fixed-window counting (the `FixedWindowRateLimiter` shape already used by
throttling), one counter per budget key, created lazily. Budget keys come from **config**
(caller id × cluster), never from request data — no attacker- or IdP-controlled key growth.
No queueing at the budget layer: a rejected request gets `429` + `Retry-After` (seconds to
window reset) immediately; queue-and-wait stays the cluster limiter's job.

**Partitioning:** the budget is per **caller id** (the app identity behind the API key) — not
per key id (key rotation must not reset a budget) and not per end user. After M14: a
`TokenExchange` caller's per-user tokens all draw on the one caller budget; per-user or
per-agent cost budgets stay the §8.3 future item (cost caps are a different mechanism).

**Scope, stated plainly:** single-instance, in-memory, per process. Windows reset on restart
and when a reload changes that caller's limits (the changed pair's window is replaced fresh;
a reload that leaves the limits alone does not hand out a fresh budget — simple and honest).
Multi-instance shared budgets need a shared counter (distributed store) — out of scope, and
the docs will say so where the config is documented.

**Audit and metrics:** rejections increment a `credprox.caller_throttle.rejections` meter
instrument tagged `credprox.caller` + `credprox.cluster`; the abort flows through the existing
audit path like other aborts (caller, route, status, problem code — no key material).

**Tests (§5.2 additions):** budget exceeded → 429 + `Retry-After` + `credprox.caller_throttled`;
per-cluster override replaces the default; allow-list-blocked request consumes no budget;
rejected request makes zero token/upstream calls; key rotation does not reset the window;
reload re-binds limits; unknown key under `Limits` fails startup AND reload (M14a); meter
increments. E13 `samples/AiGateway` gains a per-app limit block and loses its "not available
yet" note.

**Open decisions.**

1. **Window type:** fixed window (recommended — matches the existing limiter, `Retry-After`
   is exact to the window reset) — vs sliding window (smoother, ~2× memory, no exact reset
   instant to advertise).
2. **Stage placement:** new `ApplyCallerBudget = 25` stage (recommended — explicit order,
   per-cluster overrides see the resolved cluster) — vs piggybacking `AuthorizeOperation`
   with registration-order coupling (no Abstractions change, implicit order).

---

### 3.8 `CredProx.AI` (M69 design)

A seventh package for proxies that front AI providers. It is built only on the public extension
points (`IRequestFeature`, `IPipelineFeature`, `IResponseFeature`, `ICredentialProvider<TOptions>`,
`IUsageReader`, `CallerIdentity`, `CredProxRequestState`) and needs no core feature change
(ADR-0012). If the build finds one it cannot avoid, it stops and brings it to the owner rather than
widening the core. The package configures under its own top-level `CredProxAI` section (environment variables
`CredProxAI__…`), never under `CredProx:`, which refuses unknown keys. Every feature is opt-in per route through route metadata, like the core
features.

**Per-caller model allow-list.** A request feature runs after caller authentication and reads the
model the caller asked for:
- the JSON body's `model` for OpenAI-compatible and Anthropic requests (chat, completions,
  responses, embeddings, messages);
- the deployment segment of an Azure OpenAI path (`/openai/deployments/{name}/...`).

It compares that to the caller's list under `CredProxAI:Models:Callers:{callerId}` (exact, case-sensitive
names; a trailing `*` allows a prefix). A model not on the list is refused with `403
credprox.model_not_allowed` before the credential is attached. It fails closed wherever it cannot
be sure:
- a caller with no list is refused while the route enforces models (`CredProxAI:Models:UnlistedCallers`,
  default `Refuse`);
- a body over the inspection cap, a body that doesn't parse, a non-JSON or compressed body, and a
  duplicated `model` key are all refused;
- the body is read through `MeasureOutgoingBodyAsync` under the aggregate body bound, then replayed
  unchanged.

**Credential key pools.** A `KeyPool` credential type holds several API keys for one vendor. The
header name is set as for `StaticKey`, and the secrets are listed by reference. Each request takes
the next healthy key (round robin). When the vendor answers `429`, a pipeline feature marks that key
as cooling down for the response's `Retry-After`, or a configured default. Later requests skip it
until the cooldown ends. If every key is cooling down, the caller gets `429` with the shortest
remaining `Retry-After`, and no vendor call is made. Keys are named in logs, metrics and audit by
their position in the pool, never by value. The first version pools static keys only. OAuth client
pools can follow once the need is clear.

**Token-usage metering (moved from `CredProx.Operations`).** The OpenAI and Anthropic usage readers
(JSON and server-sent events) move here behind the existing public `IUsageReader`. So does the
per-route usage-format setting. `CredProx.Operations` keeps the generic metering: requests and bytes
per caller, vendor, route and status class. The metric names stay the same, so dashboards survive
the move. The configuration key moves, and the upgrade guide says exactly how (breaking, accepted by
the owner while the library has no users).

**Observability.** Each feature gets counters for refusals by reason, pool cooldowns and keys
skipped, and token usage with the existing tags. Tags are bounded by configuration, as in M50.

**Tests.** Unit and integration tests run against a stand-in vendor. Each refusal case gets a cell:
- escaped names, duplicate keys, a compressed body, an oversized body, a streaming request;
- the Azure path form;
- a pool where every key is limited;
- concurrent cooldowns.

The M50 usage tests move with the readers. A sample extends the AI gateway story. The package joins
the configuration reference, the error catalogue, the docs index and the files for AI tools.

**Later, in the same package** (owner, 2027-01-01, scheduled for the future):
- outbound prompt redaction;
- a per-caller prompt and response audit log;
- token budgets, after M71 and a usage hook.

## 4. Scope of the first release (0.3)

### In

**Phase A — credential core** (formerly 0.1)

| Area | Deliverable | Acceptance |
|---|---|---|
| Core | Feature/hook model, stages, config binding, validation, `CredProx` diagnostics | Unknown reference fails startup with a clear message |
| Credentials | `OAuthClientCredentials` (body or Basic client auth, scopes, audience) | Token fetched once under 100 concurrent requests; refreshed before expiry |
| | `LoginExchange` (any method, Basic or form body, token from JSON path / raw body / header / cookie) | Login-exchange example works from config alone |
| | `StaticKey` (header or query) | — |
| | `TokenCredential` (Azure `TokenCredential` + scope, in `CredProx.AzureKeyVault`) | Managed identity to Graph works |
| | Refresh-on-401 (retry once) | Covered by test with an upstream that rejects the first token |
| Destinations | Partitioned templates with allow-list | Non-allow-listed value → 400, never forwarded, never reaches token endpoint |
| Connections | Client certificate per cluster from a secret, PFX/PEM, reload on rotation | Rotating the secret changes the cert presented on new connections |
| Secrets | `ISecretSource` + configuration source; Azure Key Vault source in add-on | — |
| Hygiene | Inbound key header and partition header always stripped | Asserted by test |
| Plugins | `CredProx.Abstractions`, stage model, secret scoping, explicit registration | All built-ins implemented through the public API |

**Phase B — least privilege and operations** (formerly 0.2)

| Area | Deliverable | Acceptance |
|---|---|---|
| Caller auth | API-key authentication scheme: hashed keys, key ids, expiry, multiple active keys per caller for rotation; plugs into YARP's per-route `AuthorizationPolicy` | Unknown, expired or revoked key → 401; key value never logged |
| Per-caller credentials | Partition source `caller:` so each caller maps to its own vendor account | Caller A and caller B receive different upstream credentials on the same route |
| Operation allow-lists | Per caller: methods + path patterns per route (e.g. read-only analytics callers) | Disallowed operation → 403 and nothing reaches the token endpoint or upstream |
| Caller budgets (M15, §3.7) | Per-caller request budget: permits per interval, optional per-cluster override (null fields inherit); `429 credprox.caller_throttled` + `Retry-After`; unknown keys under `Limits` fail closed (M14a rule) | Budget exceeded → 429 with `Retry-After`, nothing reaches the token endpoint or upstream; one exhausted caller never touches another's budget; LoadTests: a concurrent burst admits exactly the budget and refills only on the window boundary |
| Credential health | Background probes: token obtainable, certificate expiry within N days. Exposed as ASP.NET Core health checks + metrics + warnings | Expiring cert turns health `Degraded` before expiry; failed token probe turns it `Unhealthy` |
| Audit log | One record per proxied call: caller, route, vendor, method, path template, status, latency, bytes, credential name (never value). Header and JSON-field redaction rules. `IAuditSink` | Redacted fields never appear in the sink; audit failure never fails the request |

**Phase C — traffic shaping, breadth, ecosystem** (formerly 0.3)

| Area | Deliverable | Acceptance |
|---|---|---|
| Outbound throttling **(in 0.3)** | Per-cluster rate and concurrency limits (`System.Threading.RateLimiting`), honouring vendor `429` / `Retry-After` by pausing the cluster; bounded queue | Under load the upstream never sees more than the configured rate; vendor 429 pauses traffic for `Retry-After` |
| Resilience | Adapter over `Microsoft.Extensions.Http.Resilience`: retry (idempotent only), attempt timeout, circuit breaker per cluster | POST is never retried unless explicitly enabled; open circuit → 503 |
| JWT assertion | `JwtAssertion` credential: sign an assertion with a key/cert (RS256/ES256/PS256), use as `client_assertion` (`private_key_jwt`) or exchange it (GitHub App, Salesforce JWT bearer, Google service account style) | GitHub App example obtains an installation token |
| HMAC signing | `Hmac` credential: configurable canonical string (method, path, query, selected headers, timestamp, body hash), algorithm, encoding, header layout. Opt-in body buffering with size cap | Signature verified by a reference verifier for 3 canonical-string layouts |
| Vendor presets **(in 0.3)** | `IPresetSource` + config-defined presets (`CredProx:Presets`); the six embedded vendor presets shipped in 0.3 were removed in 0.4.0 — vendor setups live in the samples (§6) | User-defined presets compose with host config; field overrides work |
| Testing kit | `CredProx.Testing` with fakes and conformance suites | All built-in credential types pass their conformance suite |

**Cross-cutting**

| Area | Deliverable | Acceptance |
|---|---|---|
| Tests | Unit, integration, security, container end-to-end, conformance | Coverage gates in §5 pass in CI |
| Examples | Thirteen runnable example projects (§6), including real public vendors | Every example runs from its README; offline ones run in CI |

### Out (after the first release, see §8)

AWS SigV4, token exchange / on-behalf-of, refresh-token grant, session-cookie login, DPoP,
NTLM/Kerberos, placeholder substitution, response scrubbing, agent-specific features (consent
signalling, budgets, approval gates), error normalisation, record/replay, admin endpoint, usage
metering, webhook verification, distributed token cache.

### Non-goals (never)

Body rewriting, pagination following, protocol bridging (SOAP↔JSON), being a general API
management product. These change what a proxy is.

---

## 5. Test coverage

Tests are part of the release deliverable, not a follow-up. A credential broker that silently attaches
the wrong credential, or forwards to the wrong host, is worse than no library.

### 5.1 Test layers

| Layer | Project | What it exercises | Tooling | Runs |
|---|---|---|---|---|
| Unit | `tests/CredProx.Tests` | Token cache, secret resolution, template expansion, config binding and validation, each credential provider against a fake `HttpMessageHandler` | xUnit, `FakeTimeProvider` (`Microsoft.Extensions.TimeProvider.Testing`) for expiry without sleeps | Every PR |
| Integration | `tests/CredProx.IntegrationTests` | Real YARP pipeline in-process: request in → transforms → outbound request as seen by a fake upstream and fake token server | `WebApplicationFactory`/`TestServer`, WireMock.Net | Every PR |
| Property / security | `tests/CredProx.SecurityTests` | Partition allow-list and header stripping against generated hostile input; no secret ever appears in logs, problem responses or forwarded headers | FsCheck, captured `ILogger` sink | Every PR |
| Container end-to-end | `tests/CredProx.E2ETests` | Real OAuth server (Keycloak), real mTLS endpoint (nginx with `ssl_verify_client`), real cert rotation | Testcontainers for .NET (`Testcontainers.Keycloak`, generic container for nginx) | Every PR on Linux; skipped on Windows runners |
| Conformance | `tests/CredProx.ConformanceTests` | Every built-in credential type, secret source and token cache run through the `CredProx.Testing` conformance suites (the same suites plugin authors use) | `CredProx.Testing` | Every PR |
| Load | `tests/CredProx.LoadTests` | Throttling holds the configured rate under burst; circuit breaker opens/closes; token cache stays single-flight under sustained load | NBomber or k6 against the in-process host | Nightly |
| Live vendor smoke | `samples/*` with `--smoke` | The public-vendor examples in §6 against the real services | Manual or nightly workflow with repo secrets | Nightly / pre-release |
| Benchmarks | `tests/CredProx.Benchmarks` | Added latency and allocations per request vs plain YARP (loopback Kestrel), plus token-cache, destination, redaction and composition hot paths | BenchmarkDotNet | Pre-release pass gated by `scripts/bench-compare.sh` against committed baselines (`baselines/<version>/`) |

### 5.2 Required test cases

Each row is a named test (or test class) that must exist before the phase that introduces the
feature is previewed. All rows must exist before the public release.

| Area | Cases |
|---|---|
| Token cache | single fetch under 100 concurrent requests; refresh before expiry (at 80% / `expires_in − skew`); failure is cached only for the negative TTL, then retried; one key's failure does not affect other keys; `Invalidate` forces a refetch; cancellation of one waiter does not cancel the shared fetch |
| OAuth client credentials | client auth as Basic header and as form body; scope and audience sent; `expires_in` missing → configured default lifetime; non-2xx and malformed JSON → `credential_unavailable` (502) with no forward |
| Login exchange | GET and POST; Basic and form credentials; token from raw body, JSON path, response header, and cookie; per-partition secrets resolved correctly; placement `Header` (default) or `Cookie` — cookie placement replaces the whole caller `Cookie` header (never merges), rejects `;`/CR/LF/NUL values and `Query`/`AttachPrefix` combos, and keeps the value in the cache/refresh/scrub machinery like any other (M23) |
| Token exchange | exact form fields (`Rfc8693`: token-exchange URN + `subject_token` + `subject_token_type`; the removed `EntraObo` mode must refuse at binding, never degrade to this shape — M27); bad-signature/expired/wrong-audience/wrong-issuer inbound → 401 with **no IdP call and no cache entry**; per-user cache isolation (A's token never served to B; a forged subject cannot poison another user's key); exchange-endpoint failure → 502; no token value in any message or log |
| Static key | header and query placement; existing caller value is overwritten, not duplicated |
| Azure `TokenCredential` | scope passed; token cached until `ExpiresOn − skew`; credential exception → 502 |
| Refresh-on-401 | upstream rejects first token → one refetch + one retry → success; second 401 is returned to caller (no loop); non-idempotent request with unbuffered body is **not** retried |
| Destinations | allowed value expands correctly; disallowed value → 400 and **no call reaches the token endpoint or the upstream**; hostile values (`attacker.com/app?`, `app#`, `app@evil`, `../`, `%2e`, unicode homoglyphs, CRLF, empty, very long) all rejected (property test) |
| Connections | PFX and PEM certs; wrong password → startup validation error; secret rotation → next connection presents new cert (verified by the mTLS container echoing the client cert subject) |
| Header hygiene | inbound key header and partition header never reach the upstream; caller-supplied `Authorization` is replaced, not merged |
| Secrets | `secret:` references resolve; missing secret → validation error naming the reference (not the value); config reload updates resolved values |
| Validation | unknown `CredProx.Credential` / `CredProx.Connection` reference; unknown credential `Type`; destination without allow-list; each produces one clear `OptionsValidationException` at startup |
| Diagnostics | metrics emitted for fetch success/failure, cache hit/miss; secret values never appear in logs at any level (asserted by scanning captured log output for every configured secret) |
| Plugin model | stages run in declared order regardless of registration order; signing stage sees the final request; a plugin's `ISecretAccessor` cannot resolve secrets outside its own config; unregistered plugin type in config → startup error; built-ins resolve only through public API (architecture test with NetArchTest) |
| Caller API keys | valid key → caller identity; unknown, expired, revoked key → 401; two active keys for one caller both work during rotation; keys compared in constant time; key value absent from logs and audit |
| Per-caller credentials | callers A and B on the same route get different upstream credentials and separate token-cache entries; caller with no mapping → 403, no token fetch |
| Operation allow-lists | allowed method+path → forwarded; disallowed method, disallowed path, path-traversal variants (`/a/../admin`, encoded slashes, case tricks) → 403 and nothing reaches token endpoint or upstream (property test) |
| Caller budgets (M15, §3.7) | budget exceeded → 429 `credprox.caller_throttled` with `Retry-After`, nothing reaches token endpoint or upstream; window reset re-admits; per-cluster override replaces the default field-by-field (unset fields inherit, `0` disables for that cluster); key rotation shares the budget; one exhausted caller never touches another's budget; unknown keys under `Limits` fail closed at startup **and** reload (M14a rule); LoadTests: a concurrent burst admits exactly the budget and refills only on the window boundary; a concurrent rebind never disposes a live limiter and the settled budget stays exact |
| Credentials unknown keys (M16, §3.3) | unknown key under a credential section — top level, nested block, preset-supplied, or a plugin type's section — fails startup **and** reload (previous registry keeps serving) naming the credential and key; a misspelled optional field (`Scopee` for `Scope`) is rejected with the real key in the known-keys list; get-only computed keys rejected; a nested block under a scalar or the `Type`/`Preset` keys (`Scope:From`, `Preset:Name`) rejected; a valid rich config (scalars, enums, nested `Partition`, leaf-array indices, any casing) binds |
| Kill switch (M18, §8.4) | `CredProx:KillSwitch` cluster/caller id lists take a vendor or caller out of service live: disabled cluster → `503 credprox.vendor_disabled`, disabled caller (after its key validated — never an anonymous bypass) → `503 credprox.caller_disabled`, neither forwarded nor reaching a token endpoint; flip off/back across reloads; a failed rebind keeps the previous switch state; the section is fail-closed (unknown key, single value instead of a list, non-index entry, blank id all refuse startup **and** reload); empty switch serves everything |
| Sections unknown keys (M17, §3.3) | unknown key under `CredProx:Destinations`/`CredProx:Connections` fails startup **and** reload (previous registry keeps serving) naming the entity and key; a nested block under a single-value key (`Partition:From`, `ClientCertificate:Blob`) rejected; a per-cluster field typo (`Clusters:vendor:PermitsPerIntervall`) rejected while cluster names stay free; unknown keys under `CredProx:Audit`/`Health`/`Throttling`/`Resilience` fail startup eagerly; at the `CredProx` root an unknown key or a misspelled section name (`Throteling`) fails startup; the full known topology and every valid rich section config (typed cluster dictionaries, list indices, any casing) bind |
| Consent signalling (M19, §8.3) | provider throws `ConsentRequiredException` → `401 credprox.consent_required` with the `authorize_url` extension member verbatim, **no forward and no token-endpoint call**; URL hygiene — absolute http(s) URLs are surfaced, relative references / non-browser schemes (`javascript:`, `ftp:`, `file:`) / embedded credentials / whitespace are dropped from the body while the consent problem still lands; consent stays distinct from `inbound_token_*` on delegated routes; refresh-on-401 — consent on the refresh fetch returns the upstream's own 401 (never 500, no retry attempted, the rejected token still invalidated); standalone handler composition propagates the typed exception to its caller |
| Response scrubbing (M20, §8.2) | an injected value reflected into the body/header/gzipped body is replaced with `[redacted]` before the caller sees it (integration: header-placement echo body, response headers, gzipped body, and the query-placement URL echo on the live Kestrel host); the streaming matcher finds a secret split at **any** read boundary, including mid-UTF-8 sequence, adjacent matches, and overlapping patterns longest-first; the encoded form of a query-placement secret is scrubbed too; the refresh-on-401 replacement token is registered alongside the first; gate chain: disabled flag, no registry, empty registry, missing/binary content-type, and empty body all pass through **byte-identical**; gzip/deflate/br of eligible types decode-scrub-forward with `Content-Encoding` dropped, undecodable (zstd) or chained encodings warn and pass through; non-UTF-8-charset bodies are a documented blind spot — patterns try raw/UTF-8/encoded forms, so UTF-16's interleaved bytes never match, and those bodies flow byte-identical; scrubbed framing never carries a stale `Content-Length`; multi-value headers keep their other values; `text/event-stream` scrubs **per event** (M22): events flush as they complete — streaming latency survives — with within-event matching exact (a secret split across an event boundary is the framing's documented residue) and an unterminated event above the buffer cap degrading safely to byte-stream hold-back semantics; plugin `IResponseFeature` dispatched on the real pipeline after the built-in; security property: the generated secret value never appears in the caller-facing bytes whatever its content, across body/gzip/event/header |
| Vendor error normalisation (M24, §8.5) | a vendor `4xx`/`5xx` text-like body becomes `application/problem+json` with the status preserved and the vendor payload embedded losslessly (`vendor_detail` parsed when it parses — objects and arrays, malformed JSON degrades to raw text, empty body omits the member; `vendor_content_type` beside it; `extensions.code: credprox.vendor_error`); the rewriter sees only already-scrubbed bytes (integration: a reflecting vendor 400/500 arrives as a problem document carrying `Bearer [redacted]`, never the token — the scrubber→normaliser order is asserted on the DI-resolved pipeline via the stable same-stage registration order); gate chain byte-identical: `<400`, `HEAD`, `text/event-stream`, binary/unknown/missing content type, declared charsets outside UTF-8/US-ASCII (review F1: a Latin-1 or UTF-16 body would arrive corrupted in the text embed — live and feature tests replay its exact bytes, with the charset warned; absent/`utf-8`/`us-ascii` normalise), undecodable and chained encodings; gzip errors normalise from the decoded bytes; the cap bounds both the buffered compressed bytes and the decoded form (gzip bomb: the caller receives the exact compressed payload, warning logged); over-cap flows byte-identical, never truncated — including a partially-read undeclared body (prefix + remainder replay survives the copy loop's zero-length probe); a body exactly at the cap still normalises; opt-outs: global `Enabled=false`, route metadata `"off"` case-insensitive (unknown values normalise), contexts without the YARP feature keep the default-on posture; the replacement carries the document's exact `Content-Length` and vendor response-level headers (`Retry-After`) survive untouched, while the dropped vendor content headers include `Content-Range` on a `416` — range-sensitive APIs opt their route out; proxy-produced problems carry `urn:credprox:errors:proxy`, rewrites `urn:credprox:errors:vendor`; `CredProx:Errors` unknown keys and a non-positive cap refuse startup; security property: the generated secret never reaches the caller's bytes through the embed (JSON and text), and the over-cap replay is byte-exact for arbitrary generated bodies |
| Credential health | expiring cert → `Degraded` N days before; failed token probe → `Unhealthy`, recovers on success; probes respect the token cache (no extra token calls when a valid token is cached) |
| Audit | one record per call with the documented fields; redacted headers/JSON fields never reach the sink; sink exception does not fail or delay the proxied request beyond a bound; records carry the trace id |
| Throttling | upstream never exceeds configured rate/concurrency under burst; queue limit → 429 with `Retry-After`; vendor 429 + `Retry-After` pauses the cluster for that duration; limits are per cluster, not global |
| Resilience | GET retried on transient failure; POST not retried unless enabled; attempt timeout enforced; circuit opens after threshold → 503, half-opens and closes |
| JWT assertion | RS256 / ES256 / PS256 signatures verify against the public key; `iss`/`sub`/`aud`/`exp`/`iat`/`jti` set correctly; unique `jti` per assertion; clock skew applied; GitHub App flow obtains installation token against a stub |
| HMAC signing | three canonical-string layouts verified by an independent reference verifier; body hash correct for empty, small and max-size bodies; body over the cap → 413; signing runs after header shaping; timestamp uses `TimeProvider` |
| Presets | user-defined preset (config or custom `IPresetSource`) validates and binds; field-level override works; unknown preset → startup error; a removed built-in name → startup error naming it and pointing at its sample; preset cannot introduce a secret reference the host did not configure |
| Scrubbing buffer pooling (M35) | dirty sentinel rents never leak into emitted bytes on either stream (logical-length reads only) while a secret split at the 16 KiB fill boundary is still redacted byte-identically; every rent returns exactly once, cleared, across abort mid-stream and abort mid oversized event with both dispose paths; a zero-length probe read between reads returns 0 and changes no state; SSE events still flush per event through pooling; reads after dispose (all four shapes, both streams) throw `ObjectDisposedException` without touching the pool; **a read in flight at dispose** transfers ownership of **both the pending and the output buffers**: dispose completes without returning a buffer a reader may touch, the resuming read discards what the transport wrote and fails closed, its completion performs the single cleared return, the SSE produce loop never re-enters the fill after dispose, and a batch handed to a re-rent mid-copy is caught as foreign bytes in the reader's destination (stress witness: dispose is aimed at the batch's live copy window measured through a recycling pool, and a page-fault-paced read turns any mid-copy return into cleared bytes) |
| Compatibility | full integration suite runs on `net10.0` (the only target since the M5 gate, 2026-10-14) |

### 5.3 Coverage gates

| Metric | Gate | Tool |
|---|---|---|
| Line coverage, `CredProx` core | ≥ 90% | coverlet (`XPlat Code Coverage`) + ReportGenerator |
| Branch coverage, `CredProx` core | ≥ 80% | same |
| Line coverage, add-on packages | ≥ 80% | same |
| Line coverage, `CredProx.Abstractions` + `CredProx.Testing` | ≥ 80% | same |
| Mutation score, token cache, destinations, allow-lists, signing | ≥ 70% (reported, not blocking for the first release) | Stryker.NET, nightly |

Coverage reports are attached to every PR (CI job summary / artifact). A PR that lowers core
coverage below the gate fails. Coverage is a floor, not the goal: §5.2 is the real definition of
"tested".

### 5.4 Mutation testing and coverage-guided fuzzing (M31 design)

Both suites in §5.1–§5.3 are written by the same minds that write the code; coverage says a line
ran, not that the test would notice it broken. Mutation testing and coverage-guided fuzzing are the
two tools that do not share those blind spots. M31 adds them as measurement tools — the deliverable
is findings and the tests they earn, not a score for its own sake. All numbers below are measured
on the dev box (20 cores, .NET SDK 10.0.114), not estimated, except where marked projected.

**Mutation — Stryker.NET, host-side, repo-local tool.** `dotnet-stryker 5.0.0` pinned in
`dotnet-tools.json` (restore with `dotnet tool restore`; runs on net10.0 against `src/CredProx`
with `CredProx.Tests` as the test project, coverage-based mode). No host installs needed — unlike
fuzzing, mutation is pure managed tooling. Measured:

| Run | Mutate scope | Tested mutants | Result | Wall time |
|---|---|---|---|---|
| Spike 1 | one file (`Pipeline/TokenRefreshTargets.cs`) | 1 | 1 killed, 100% | 2 min 13 s |
| Spike 2 | `Callers/**` (caller auth + allow-lists) | 411 | 346 killed / 65 survived, 79.7% | 3 min 12 s |

Fixed overhead is ~2 min 14 s (whole-project mutant generation + test discovery); the marginal cost
after that is ~0.14 s per mutant with 20 parallel workers. Projected full-core run: Callers' 1.5k
lines yielded 411 testable mutants (~0.28/line) → the 14.4k-line core is roughly 4k testable
mutants ≈ 10–15 min wall. Per-area runs (1–3 min each) fit a PR; the whole core fits nightly. Two
honest caveats: Stryker generates mutants project-wide and discards 1,235 as compile errors before
the mutate filter (score denominators exclude them; they are generator noise, not code quality),
and `dotnet stryker` in Stryker 5 has no `--log-level` flag (it fast-fails rather than ignore it).

Phase B scope, in priority order (security-critical first): `Callers/` (caller authentication,
path/operation allow-lists), credential attach + header hygiene (`Yarp/`, `Pipeline/`), response
scrubbing (`Scrubbing/`), token cache + refresh (`TokenCaching/`, `Credentials/` cache paths),
config validation (`Startup/`, binding), JWT/HMAC signing (`Credentials/` signing). Then the rest
of `src/CredProx` nightly if the schedule stays sane. Every surviving mutant is triaged as either
(a) a test gap — fixed by a test that fails without the source fix, testing behaviour someone
relies on, not a mutant-specific poke — or (b) equivalent/unkillable with a one-line justification
(and checked by independent review). Scores are reported per area before and after.

**Fuzzing — AFL++ in a pinned container.** The dev box has no clang and nothing may be installed on
it, so the whole toolchain lives in a container: `aflplusplus/aflplusplus` pinned by digest
(`sha256:9b168a35bf0d5a270ed96b5017d7012805a8cedb37e40d9fea8f4e8c57200d24`) with the .NET 10 SDK
installed inside (dotnet-install, channel 10.0), `SharpFuzz` + `SharpFuzz.CommandLine` 2.3.0
pinned (Central Package Management). The spike proves the loop works on net10.0: publish the
harness framework-dependent, `sharpfuzz` instruments the managed `CredProx.dll` in place, and
`afl-fuzz` runs it through the plain `dotnet` host. Measured: **44,010 execs/sec** single-core, 37
queue items grown from 4 seeds in 87 s, and the seeded canary violation was caught and minimized
to `/allowed/x` in 15 s — so instrumentation feedback and crash capture both work. No ReadyToRun
stripping was needed (framework-dependent build output is plain IL). The required incantation,
recorded in `tests/CredProx.Fuzz/spike-in-container.sh`: `AFL_SKIP_BIN_CHECK=1` (the ELF target is
the uninstrumented `dotnet` muxer), `DOTNET_TieredCompilation=0`, `DOTNET_ReadyToRun=0`.

Harness layout: `tests/CredProx.Fuzz` — deliberately **not** in `CredProx.slnx`, so it is out of
the CI build, the five suites, the coverage gate and the pack. `src/CredProx` grants it
`InternalsVisibleTo` so targets are the real internal gates, not a public-API shadow of them. Each
target is a `Fuzzer.OutOfProcess.Run` loop with a stated invariant; an invariant violation is a
crash, minimized with `afl-cmin`/`afl-tmin` in the same container. Phase B targets and invariants:

| Target | Invariant (crash = violation) |
|---|---|
| Path patterns / allow-list matching | a path with a dot segment or encoded separator is never admitted to a caller pattern |
| Header/credential attach hygiene | no CR/LF/NUL survives into a forwarded header value; inbound credential headers never re-appear upstream |
| Response secret scrubber | an injected secret never appears in the output, whatever the chunk boundaries |
| SSE event framing | no secret survives; framing round-trips (events in = events out) |
| Config key validation | unknown keys refuse without crashing; nothing throws uncaught |
| Small parsers (`Retry-After`, media-type charset, HMAC canonical string) | never throw on any input; canonical strings are injective |

Time-boxed runs (hours, not days), corpora kept scrubbed and small (seeds above carry no real
material), crashes reproduced as regression tests under `tests/` with the root cause written up; a
crash that is a library bug is fixed in `src/` as its own commit and called out as security-
relevant if it touches the gates in §5.2. Reporting lands in `docs/testing-report-m31.md`: scores
per area, every finding, and an explicit list of what these tools did **not** cover. Rerun scripts
alongside the harness.

**Nightly-CI fit (proposed, not wired):** nightly job runs the full-core mutation sweep (~15 min)
and a fixed-seed 30-min-per-target fuzz session in the container, artifacts = Stryker report + new
crashes only; PR jobs run only the changed-area mutation scope. Nightly mutation score is reported,
not a hard gate, matching the §5.3 row.

### 5.5 Soak and failure-injection testing (M33 design)

Every layer above §5.5 is minutes-scale: a test runs, asserts, and exits. Nothing there answers
what the release line does over **hours** in the hot path of every vendor call, or what it does
when the IdP, the vendor, or the network between fails mid-request. This layer runs the real
proxy against stub upstreams behind a fault proxy (Toxiproxy), under sustained load, and holds it
to three doctrines: no unbounded growth, no stuck states, no secret in any error surface — and
every expectation is written **before** its run, so any result can still fail.

**Topology** (one isolated Docker network; images pinned by digest; only `127.0.0.1` published):

| Container | Image @ digest | Role | CPU | Mem |
|---|---|---|---|---|
| soakhost | built from `tools/m33-soak/SoakHost` (published on the host, copied onto the pinned `mcr.microsoft.com/dotnet/aspnet@sha256:aa89a25c13f60a1df1018742e6e7fecd8d93cba469f3d079de410ff1390634ac`; CredProx restored as the published package) | proxy under test: 3 credential types (StaticKey, OAuth client-credentials, Login exchange), 3 caller API keys, an SSE route with response scrubbing on, throttling + circuit breaker configured, config reload via file-watch rebind | 2.0 | 1.5 GiB |
| wiremock | `wiremock/wiremock@sha256:d13997cd7b52583528a766019cfe7d4e91c4d224a67bdaa6f60efbb532f32176` | stub IdP (`/idp/token`, controllable `expires_in`) + stub vendor (echo/reflect of received secrets, SSE stream, `429`+`Retry-After` and `5xx` scenarios, request journal for counts) | 1.5 | 1.0 GiB |
| toxiproxy | `ghcr.io/shopify/toxiproxy@sha256:6ab0847e939e66c620fd5ef837677f28b62afb7e728491a61ed0c702cc610203` | fault proxy between soakhost and wiremock: two proxies, `idp` and `vendor`; API on `127.0.0.1:8474` only | 0.5 | 256 MiB |
| k6 | `grafana/k6@sha256:db712b9eb4c02d9157fc9b548d144c6bba55a74c4331ecad23e046f0287ecfa9` | bounded load generator: mixed workload across the three credential types, three callers, SSE streams kept open; VU count capped in the scenario scripts | 2.0 | 1.0 GiB |

Σ caps 6.0 CPU / 3.75 GiB — inside the hard run budget (§ below). The soakhost's upstreams are the
Toxiproxy listener ports only, so every byte to and from an upstream crosses the fault proxy.
Container `--cpus`/`--memory` caps are set in `tools/m33-soak/compose/docker-compose.yml`; load
generators are self-bounded.

**Steady soak** (Phase B, after maintainer review): warm-up 15 min, soak 4 h. Per-30 s CSV from an
in-host collector: RSS (`Environment.WorkingSet`), GC heap bytes + gen2/LOH counts, managed thread
count, open socket count, token-cache entry count (counted by a per-key probe list the soak config
declares), plus a wiremock-journal fetch per interval; k6 writes per-interval latency percentiles.
Pass, evaluated after warm-up: RSS slope over the last 2 h ≤ +5 MB/h **and** heap bytes inside the
same ±10 % band as hour 1; sockets and threads within ±10 % of the warm-up plateau; cache entries
bounded (≤ declared keys × 1.5); error-rate drift between hour 1 and hour 4 ≤ 0.1 pp; k6 p99
within 2× of its first-hour value. Any breach is a deviation — triaged, not waved.

**Faults.** Each scenario: set the toxic or WireMock scenario → hold the stated load → remove →
measure recovery. Expected behaviour below is fixed **before** the runs; deviations are triaged as
library bug (fix in `src/` with a regression test, full §5.3 gates, security callout if secrets are
involved) or harness/expectation error (named, with evidence).

| # | Fault | Expected behaviour (pre-stated) |
|---|---|---|
| 1 | IdP slow (latency toxic ±100 ms on `idp`), then down (reset_peer) | single-flight holds: concurrent waiters share one fetch — journal shows one `/idp/token` per cache key per window despite N waiters; callers get the documented `credential_unavailable` 502 problem shape; on recovery no thundering herd: ≤ 2 token-endpoint requests per key to re-admit the first burst; cache recovers within one refresh cycle |
| 2 | Vendor `429` bursts carrying `Retry-After` (two 30 s bursts) | cluster pauses ≈ `Retry-After` (±1 s) then lifts on its own; queued-over-limit callers get 429 with `Retry-After`; vendor journal shows no request the pipeline did not admit — nothing is silently retried |
| 3 | Vendor `5xx` burst | circuit breaker opens at the configured threshold → 503 problem; half-open probes reach the vendor exactly at the configured count; closes after the configured successes |
| 4 | Connection reset mid-response and mid-SSE (timeout / reset_peer on `vendor`) | every affected caller request ends in a clean failure within the attempt timeout (no hang); sockets return to the warm-up baseline within 60 s of toxic removal (no leak); the SSE consumer sees a terminated stream, not a stall |
| 5 | Config reload under load: one atomic config edit swaps credential secret **and** destination generation together (gen-tagged vendor paths), plus an allow-list edit | vendor journal pairs each request's generation tag with the secret that matches it: zero mixed pairs; a failed rebind keeps the previous registry serving (§5.2 reload rules) |
| 6 | Key Vault rotation under load (design decision 2026-11-08): the **real** AzureKeyVault config provider (`AddAzureKeyVault`, 1.3.x line as shipped) with `ReloadInterval` against a loopback KV stub on the WireMock — only the SecretClient transport is swapped (M29 reloadproof pattern); stub flips the value and bumps `attributes.updated`. The config-file rebind stays as the secondary rotation witness inside fault 5 | next-mint semantics (M29 design decision): minted tokens keep working until expiry; new mints pick the rotated value within two provider ticks; no 401 storm at the swap and zero extra vendor failures across it; exactly one provider reload per flip (no polling storm) |
| 7 | Clock skew around token expiry (skewed stub IdP: returns `exp` already inside the skew window, then past) | near-expiry tokens refresh instead of being served; zero vendor `401`s attributable to expired tokens; refresh requests stay single-flight (no early-expiry storm) |
| 8 | Slowloris-style slow callers (bounded script, ≤ 64 sockets, drip bodies) while k6 runs | normal callers' p95 moves ≤ +20 %; extra abusive sockets are refused by Kestrel limits, not by thread exhaustion (thread count stays in the warm-up band); dropping the slow clients returns everything to baseline |

**Secret hygiene under fault.** At scenario start the harness injects fresh random sentinel values
as: the caller keys, the IdP client secret and token value, the vendor key, and a value the vendor
stub reflects back into bodies and headers. After **every** scenario and at soak end, `secret-scan`
greps every log line, every error/problem body captured by k6, the WireMock journal dump, and the
collector CSV for the sentinels: **zero hits required**; the scan's pattern list and results live in
the run directory only, never in the repo.

**Machine budget (hard rule).** The run stays ≤ ~8 cores / ~6 GiB across everything (the Σ caps
above); `uptime` is sampled every ≤60 s by run-soak.sh and every 30–60 min by the phase drivers; if the 5-min load average passes 40 (threshold overridable via `SOAK_LOAD_LIMIT`) the runner stops only this run's label-tagged one-off k6 containers, reports the load gate as a named failure (BACKOFF-GATE-FAIL in run-soak.sh), and tears down. `tools/m33-soak/scripts/teardown.sh` removes containers, network,
and volumes for this run alone and is the last step of every script path — no container outlives a
scenario, clean or failed.

**Time estimate.** Phase A (this design + harness): done in-branch. Phase B: setup + 15 min smoke
~0.5 h, warm-up + steady soak 4.25 h, 8 faults × ~15 min with recovery measurement ~2 h, report
~0.5 h → ~7.25 h wall-clock, run in order 1→8 so a mid-way stop still leaves the longest scenarios
covered.

**Reporting.** `docs/testing-report-m33.md`: per-scenario expectation → observed → verdict, the
slope/band numbers as CSV or ASCII graphs, triage entries for every deviation, and an explicit
**not-covered** list (real vendor behaviours, Windows, real Key Vault, multi-instance). Re-run
scripts land beside the harness; results are cited, raw run directories are not committed.

**Nightly-CI fit (proposed, not wired):** a ~20 min nightly short soak (5 min warm-up + 15 min
steady, faults 1 and 2 as 60 s probes) catches growth and single-flight regressions on the
nightly runner; PR jobs unchanged. Wiring is a separate owner decision.

### 5.6 Benchmark regression tracking

Per-request cost is part of the product, so regressions are gated, not just reported.
Full procedure, baseline refresh policy and measured noise tables live in
`docs/benchmarks.md`; this section fixes the design.

**Topology.** `OverheadBenchmarks` boots real Kestrel hosts on loopback sockets in one
process: a stub upstream (header echo, OAuth token endpoint, flushed SSE stream) behind
plain YARP and behind CredProx with identical routes. No TestServer — the HTTP path is
the one consumers run. The plain-YARP arm is the BenchmarkDotNet baseline, so report
ratios are the per-request overhead within one run.

**Scenarios.** (a) plain YARP baseline; (b) static-key header attach; (c) OAuth
client-credentials on a warm token cache; (d) (c) plus response scrubbing (the
production default); (e) SSE time-to-first-event, plain versus CredProx with attach and
scrubbing. Micro suites cover the token cache, destination registry, audit redactor and
composition presets. All five suites are measured and committed (`baselines/0.9.1/` is
the first reference). M35 (2026-11-10) pooled the scrubber's batch and pending buffers
against this gate: the OAuth cache-hit scrub arm's per-request allocation fell from
42,650 B to 9,729 B — 1.7× the same run's plain-YARP control, down from 7.5× — with the
scrub arm's Gen0 collections roughly quartered; SSE connections 81,129–88,747 B (was 116,243 B).
Current figures and the honest run-to-run ranges live in `docs/benchmarks.md`.

**Thresholds and rationale** (from unchanged-rerun noise on a shared machine):
allocated bytes per operation fail above +32 B — deterministic arms drift ≤0.1% (SSE
arms are proportional at +8% because their allocations depend on stream-abandon
timing); same-run ratio rises warn above 15% everywhere (set above the measured 13%
micro drift, so an unchanged rerun passes without warnings) and additionally fail
above 25% for the micro suites, while the loopback-HTTP overhead suite is warn-only
for timing (noise reaches 2.8×); absolute mean shifts always warn only (15%). A
method or suite missing from a run FAILs (`ALLOW_PARTIAL=1` escapes deliberately);
a missing or zero baseline arm always FAILs. A deliberate allocation and a
deliberate delay were each caught by `scripts/bench-compare.sh` during development,
and an unchanged rerun passes the gate without warnings.

**Not covered.** Absolute throughput or p99 under concurrent load (the load harness
covers pressure behaviour); CPU-time regressions that leave allocations and wall time
within noise; a slowdown confined to the plain-YARP baseline arm (the ratio is blind to
it by construction — the absolute-mean warning is the backstop); single-arm suites
(`AuditRedactorBenchmarks` has no ratio gate — its only method is its own baseline, so
only allocations and the mean warning guard it). Timing gates are tuned
for a shared machine; the doc describes what tightens on a dedicated quiet one.

---

## 6. Example projects

Examples are the main documentation. Each one is a small, runnable ASP.NET Core host with its own
README that states: what it demonstrates, what you need (nothing / Docker / a free vendor account),
the exact config, and a `curl` command showing the request **without** a credential going in and
the upstream receiving one.

All examples use **configuration only** for the vendor integration, with no vendor-specific C#.
That is the point they demonstrate.

| # | Project | Demonstrates | Needs | Runs in CI |
|---|---|---|---|---|
| E1 | `samples/QuickStart` | Smallest possible host. `StaticKey` injected into calls to a public echo service (`postman-echo.com/headers`); the response shows the header the upstream received | Nothing | Yes (as a smoke test against a WireMock stand-in; live call optional) |
| E2 | `samples/OAuthKeycloak` | `OAuthClientCredentials` end to end: Keycloak issues tokens, a small protected API validates them, CredProx sits in between. Shows single-flight, refresh, and refresh-on-401 (via a Keycloak token revocation script) | Docker (`docker compose up`) | Yes |
| E3 | `samples/MutualTls` | Client certificate per cluster. Two variants: a local nginx that requires a client cert and echoes its subject (runs offline), and the public `client.badssl.com` test endpoint with BadSSL's published test certificate. Includes a cert-rotation walkthrough | Docker for local; nothing for badssl | Local variant: yes |
| E4 | — | **Removed (M40, owner 2026-11-15).** Spotify was a weak example; E2 and E5 show the same mechanism (OAuth client credentials, Basic client auth). The removed `spotify` preset's migration error points at E2 | — | — |
| E5 | `samples/MicrosoftGraph` | Two credential styles against Graph, both explicit config: Entra app client credentials (`https://graph.microsoft.com/.default`), and Azure `TokenCredential` / managed identity with **no stored secret**. Shows Key Vault as the secret source | Entra tenant + app registration; Azure for the managed-identity variant | Build + offline smoke (`samples/MicrosoftGraph/smoke.sh`) |
| E6 | `samples/ADP` | ADP's original certificate arrangement as config: OAuth client credentials (Basic client auth, query-string grant kept verbatim) **plus one named mTLS connection presented on both the token call and the API calls**, the certificate a base64 passwordless PFX — the Key Vault certificate backing-secret format, so an existing vault certificate drops in unchanged (PEM auto-detected too). nginx enforces the certificate offline (subject logged per path), the measured wire shape is recorded, and a Key Vault variant shows live certificate rotation reaching new connections without a restart — witnessed offline against a loopback stub. Real endpoints switch in via config | Docker (nginx mTLS + WireMock + offline Key Vault stub); real vendor accounts optional | Yes |
| E7 | `samples/PerCallerCredentials` | Inbound API keys; two callers mapped to different vendor accounts on the same route; a read-only caller blocked from POST by its allow-list; audit records for all three | Docker (Keycloak as the vendor) | Yes |
| E8 | `samples/GitHubApp` | `JwtAssertion` → GitHub App installation token → GitHub REST API, the whole flow in explicit config: the generic JwtAssertion in `BearerExchange` mode with GitHub's response shape | A GitHub App (free) | Nightly smoke; stub mode in CI |
| E9 | `samples/HmacSigning` | `Hmac` credential against a local signature-verifying stub API; shows canonical-string configuration and body buffering limits | Nothing | Yes |
| E10 | `samples/CustomPlugin` | Writing a plugin: a custom credential type in ~50 lines, registered explicitly, tested with `CredProx.Testing` conformance suites. The template for community plugins | Nothing | Yes |
| E11 | `samples/Operations` | Throttling under load with a vendor stub that returns 429 + `Retry-After`, circuit breaker, health checks and dashboards (Aspire AppHost wiring E2, E3, E6) | Docker | Yes (load script shortened) |
| E12 | `samples/LoginExchange` | Vendor-neutral session login: `LoginExchange` form login against a WireMock stub, `{partition}` per-environment partitions (one credential serves many environments), and the partition allow-list — the mechanism the old HrIntegrations Cayuse demo showed | Nothing (WireMock) | Yes |
| E13 | `samples/AiGateway` | AI provider gateway: internal apps authenticate with their own caller API keys, CredProx injects the real provider key (`StaticKey` header), per-caller operation allow-lists (chat-only vs. admin/files blocked), per-caller request budgets (`Limits`, M15: one chatty app cannot exhaust the shared provider for the others), cluster throttling, audit records — SSE streaming passthrough proven by an in-process stub that flushes two events 400 ms apart | Nothing (in-process provider stub) | Yes |
| E14 | `samples/TokenExchange` | `TokenExchange` (Rfc8693) against real Keycloak 26: CredProx validates the caller's inbound user token (signature/issuer/audience/lifetime), exchanges it per user for a downstream-audience token, and the protected downstream's audience check proves the inbound token never reaches it; forged inbound → 401 with no exchange; caller key still required | Docker (Keycloak 26.2, standard token exchange) | Yes |
| E15 | `samples/AgentEgress` | AI agent egress (§8.3): an MCP-server/agent runtime calls a Salesforce-shaped vendor through CredProx holding **only its own caller key** — per-agent operation allow-lists as tool boundaries (CRM agent reads, support agent opens cases, neither can do the other's job), `OAuthClientCredentials` in `FormPost` client-auth (Salesforce's spelling), one shared credential whose cached session token both agents ride (token-endpoint issuance count proves it), and response scrubbing (§8.2) removing the session token the stub's `debug_authorization` field echoes back; README carries the MCP production topology and the real-org switch | Nothing (in-process Salesforce stub) | Yes |
| E16 | `samples/SessionCookie` | Session-cookie login (§8.1) — the generic successor to the original Cayuse demo (F6's `Mode: Contains` environment header becomes a strict allow-list): `LoginExchange` POSTs a form login, captures the `Set-Cookie` session and replays it (`Location: Cookie`, replaced not merged — caller cookies never reach the vendor), `{partition}` per-environment accounts and secrets with one login each, transparent refresh through a server-side 401, scrubbing of the session the stub's `debug_cookie` field echoes back, and the M24 showcase: a vendor 404 arrives at the caller as a normalised RFC 7807 problem (`urn:credprox:errors:vendor`, scrubbed `vendor_detail`) while the opted-out `/crm-raw/...` route (`"CredProx.ErrorNormalisation": "off"`) returns the vendor body byte-as-written | Nothing (in-process CRM stub) | Yes |
| E17 | `samples/AzureContainerApps` | The host a user deploys to Azure Container Apps: caller keys at the ingress, the vendor credential from Key Vault through the app's managed identity, an explicit reload interval and health probes, all config-driven. The live-verification harness (one image, proxy / counterparty / battery / reload-proof roles, zero public listeners) moved to `tools/aca-live-harness/` in M42 and stays the live gate | Nothing offline; Azure resources for a real deployment | Build (solution); offline SampleSmokes cell; live gate via the harness |
| E18 | `samples/CallerApiKey` | The caller side as config: a route that requires `X-API-Key`, validated against a secret-backed SHA-256 store (the hash is itself a `secret:` reference, no key material in config literals), missing and wrong keys refused with the same 401 and nothing echoed, and the key stripped before forwarding — the upstream stub's journal proves it never arrives | Docker (WireMock stub) | Yes |

No sample references a built-in preset: since 0.4.0 the library ships none, and every vendor's
full setup is plain config in its own isolated sample.

### Planned after the first release

| Example | Shows |
|---|---|
| `samples/AwsSigV4` | Calling AWS APIs through `CredProx.Aws` |

### Example quality bar

- Each example builds and runs against the **released package**, not a project reference. A CI job
  repoints examples to the freshly packed `.nupkg` before release, which catches packaging mistakes.
- No real secret is ever committed. Examples read secrets from user-secrets or environment variables
  and fail with a clear message naming the missing value.
- Every README ends with a "what just happened" section that traces one request through CredProx.

---

## 7. Engineering and release

- **Targets:** `net10.0` and `net11.0` (.NET 8 was dropped at the M5 gate, 2026-10-14; .NET 11 was added at M63). Core is a class library (`Microsoft.NET.Sdk`), not a web project.
- **Dependencies (core):** `Yarp.ReverseProxy` 2.3.x, `Microsoft.Extensions.*` abstractions only.
- **Layout:**
  ```
  src/CredProx.Abstractions/          plugin contract
  src/CredProx/                       core + built-in features
  src/CredProx.AzureKeyVault/         add-on: Key Vault secret source, TokenCredential
  src/CredProx.Testing/               fakes + conformance suites for plugin authors
  tests/CredProx.Tests/               unit
  tests/CredProx.IntegrationTests/    in-process YARP + WireMock.Net
  tests/CredProx.SecurityTests/       property tests, secret-leak checks
  tests/CredProx.ConformanceTests/    built-ins through CredProx.Testing
  tests/CredProx.E2ETests/            Testcontainers: Keycloak, nginx mTLS
  tests/CredProx.LoadTests/           throttling, circuit breaker, cache under load
  tests/CredProx.Benchmarks/          BenchmarkDotNet
  samples/                            E1–E16 (§6)
  ```
- **Repository:** `https://github.com/GravLabs/cred-prox` is the canonical source home
  (M25, approved 2026-10-29); the internal repository remains the `origin` remote
  and the package-registry host for the current release line. The POC history is imported
  so the provenance is kept; the POC projects move to `poc/` in M1 and are deleted once
  E6 replaces them.
- **CI:** GitHub Actions (`.github/workflows/`).
  PR workflow: build + unit + integration + security + conformance, E2E (needs Docker on the
  runner), coverage gates, offline examples. Nightly: live vendor smoke tests, load tests, Stryker.
  Linux runner is required; a Windows runner is optional (the code has no Windows-specific paths
  except certificate key-storage flags, which get a unit test on each OS when available).
- **Packages:** previews (`0.3.0-preview.N`, one per phase) publish to the **machine-local NuGet
  package registry** for internal use; releases publish there too (plan §9 decision 3; nuget.org
  postponed — see PUBLISHING.md).
- **Public source:** resolved by M25 — GitHub (`GravLabs/cred-prox`) is the public home for
  SourceLink, issues and contributions; the launch is a squashed clean-start snapshot, no
  full history. See §9 decision 2.
- **Package quality:** SourceLink, deterministic build, symbols package, XML docs, README in package,
  `PackageValidation` baseline set at the public release.
- **Repo hygiene:** `SECURITY.md`, `CONTRIBUTING.md` (including how to contribute presets and
  plugins), changelog, issue templates.
- **Licence:** MIT (unchanged). Because `Forwarder.cs` is removed, no copied .NET Foundation code remains.

### Milestones

| # | Phase | Milestone | Rough effort |
|---|---|---|---|
| M1 | A | Repo restructure, `CredProx.Abstractions` + stage model, core skeleton, CI with coverage | 1.5 days |
| M2 | A | Token cache + secret source (with scoping) + validation, unit tests | 1.5 days |
| M3 | A | Credential providers (OAuth CC, LoginExchange, StaticKey, TokenCredential) + refresh-on-401, unit + integration tests | 2 days |
| M4 | A | Destinations, connections/cert reload, client factory subclass, security property tests | 1.5 days |
| M5 | A | Container E2E (Keycloak, nginx mTLS); examples E1–E6; **preview 1** to the machine-local registry | 2.5 days |
| M6 | B | Caller API-key auth, per-caller credentials, operation allow-lists, with tests | 2.5 days |
| M7 | B | Credential health probes, audit log + redaction + sinks, with tests; example E7; **preview 2** | 2.5 days |
| M8 | C | Outbound throttling + resilience adapter, load tests | 2 days |
| M9 | C | JwtAssertion + Hmac credential types (body buffering), with tests; examples E8, E9 | 2.5 days |
| M10 | C | Presets (mechanism + 6 presets), `CredProx.Testing` + conformance suites; examples E10, E11; **preview 3** | 2.5 days |
| M11 | — | Benchmarks, docs, security self-review, examples against packed `.nupkg`, public release `0.3.0` | 2 days |
| M12 | — | Remove the six built-in presets (breaking, targets `0.4.0`): every vendor an isolated explicit-config sample — E6 split to `samples/ADP`, new E12 `samples/LoginExchange` — removed-preset startup error pointing at the sample | 1 day |
| M13 | — | Example E13 `samples/AiGateway`: AI provider gateway on existing features — caller keys, `StaticKey` provider-key injection, per-caller operation allow-lists, cluster throttling, audit, SSE passthrough | 0.5 days |
| M14a | — | Fix (approved 2026-10-17, from the M13 finding): the caller allow-list **fails closed on config typos** — unknown keys under `CredProx:Callers` (incl. nested allow-list entries) and `CredProx:CallerAuth` refuse startup and reload with an error naming the caller and key | 0.5 days |
| M14 | — | `TokenExchange` credential type (design §3.6, signed off 2026-10-17; starts after M14a): RFC 8693 + Entra OBO modes (OBO removed in M27, ADR-0002), CredProx validates the inbound user token (signature/issuer/audience/lifetime), per-user cache key `(credential, partition + subject)`, `CredentialRequestContext` gains `InboundToken`/`CachePartition`, example E14 `samples/TokenExchange` (Keycloak), adversarial pass before close | 2.5 days |
| M15 | — | Per-caller request budgets (design §3.7, signed off 2026-10-18): caller `Limits` block (permits per interval, optional per-cluster override), `CallerBudgetFeature` at `Stage.ApplyCallerBudget`, `429 credprox.caller_throttled` + `Retry-After`, M14a unknown-key rejection extended to `Limits`, E13 shows per-app budgets | 1 day |
| M16 | — | Fail-closed unknown-key validation for `CredProx:Credentials` (approved, from the §8.6 backlog): keys the credential's options type does not declare — top level, nested blocks, preset-supplied, or a plugin type's section — refuse startup **and** reload (previous registry keeps serving) with an error naming the credential and key; allowed keys derived from the options type by reflection so plugins declare their own keys; `samples/MicrosoftGraph` variants split their credential files (null-clearing across types is now rejected) | 0.5 days |
| M17 | — | Fail-closed unknown-key validation for the remaining sections (approved 2026-10-19, from the §8.6 backlog): unknown keys under `CredProx:Destinations`/`CredProx:Connections` refuse startup **and** reload (previous registry keeps serving); `CredProx:Audit`/`Health`/`Throttling`/`Resilience` and unknown keys or misspelled section names under the `CredProx` root refuse startup; typed cluster-dictionary entries validated against their options type; the M16 walker extracted into the shared `ConfigKeyValidator` | 0.5 days |
| M18 | — | Kill switch (approved 2026-10-20 as the first of the approved §8 batch, §8.4): `CredProx:KillSwitch` takes clusters and callers out of service by config, live on reload — `Stage.ApplyKillSwitch` answers `503 credprox.vendor_disabled`/`credprox.caller_disabled` before any forwarding or token work, a failed rebind keeps the previous switch state, and the section itself is fail-closed (walker list rule: non-index list entries refuse startup; a blank id or a single value instead of a list too) | 0.5 days |
| M19 | — | Consent-required signalling (approved 2026-10-20 as part of the §8 batch; design signed off: plugin contract, 401): Abstractions gains `ConsentRequiredException(authorizeUrl, message)`; the attach feature maps it to `401 credprox.consent_required` with the `authorize_url` problem extension member (surfaced only for an absolute http(s) URL without credentials) and never forwards; refresh-on-401 keeps the upstream's own 401 when the refresh reports consent (no 500, no retry); `samples/CustomPlugin` demonstrates the plugin-side signal; the future refresh-token grant (§8.1) emits the same signal natively | 0.5 days |
| M20 | — | Response secret scrubbing (approved 2026-10-20, third of the approved §8 batch after M18/M19, §8.2): any value the pipeline injected is removed if upstream reflects it back — streaming-aware byte matcher (cross-chunk, longest-first, UTF-8 safe), response headers + text-like bodies, gzip/deflate/br decoded-scrubbed-forwarded transparently, encoded form covered; default-on with global `CredProx:Scrubbing:Enabled=false` opt-out; ships as the first built-in `IResponseFeature` at the new `Stage.ShapeResponse`, dispatched end-of-pipeline pre-copy; security milestone: adversarial pass before close | 1 day |
| M21 | — | Example E15 `samples/AgentEgress` (plan §8.3, approved 2026-10-20 as the fourth of the approved §8 batch): AI agent egress — an MCP-server/agent runtime holds only its own caller key; per-agent operation allow-lists are the tool boundaries; Salesforce `OAuthClientCredentials` in `FormPost` client-auth as pure config; one shared credential whose cached session token serves both agents (issuance count proves it); the M20/M22 scrubber removes the session token the stub echoes in `debug_authorization`. README carries the MCP production topology and the real-org switch | 0.5 days |
| M22 | — | SSE event-framed scrubbing (decided 2026-10-20, found by the E13 smoke after M20 closed): `text/event-stream` was byte-scrubbing, and the matcher's hold-back delayed every event by the longest secret's look-ahead — breaking E13's shipped streaming guarantee. Events now flush as each completes, with exact within-event matching; a secret split across an event boundary is the documented residue; unterminated events past the 64 KiB cap degrade to byte-stream hold-back semantics (memory bounded, no leak). E13 expectations updated: the stub's echoed key now arrives `[redacted]` (the stub's own 200-vs-401 check proves injection happened). Matcher core extracted as the shared `SecretScrubber` primitive — one audited implementation behind both framings | 0.5 days |
| M23 | — | Session-cookie login (§8.1, selected 2026-10-20 for 0.7: "a generic version of the original cayuse example"): `LoginExchangeOptions` gains `Location` (`Header` default, or `Cookie`) and `Name` (cookie mode defaults the name to `ResponseField`); cookie placement replaces the entire `Cookie` header — never merges, so caller cookies never travel to the vendor — with value guards (`;`/CR/LF/NUL refused) and fail-closed startup rules (cookie must be named, `Query` placement and `AttachPrefix` refused for this type); extraction and placement stay independent (`Location: Cookie` with any `Response` mode); cache, refresh-on-401, scrubbing and audit apply unchanged. Example E16 `samples/SessionCookie`: the generic Cayuse-shaped vendor — form login → `Set-Cookie`, `X-API-Env` strict allow-list closing the F6 host-swap bug class, per-environment accounts and secrets, transparent refresh through server-side expiry, scrubbed `debug_cookie` echo | 1 day |
| M24 | — | Vendor error normalisation (§8.5, approved 2026-10-20 as the second of the 0.7 pair, security milestone): a vendor's `4xx`/`5xx` text-like error body becomes a uniform RFC 7807 `application/problem+json` document, default-on — status preserved verbatim, the vendor's payload lossless as the `vendor_detail` extension member (parsed JSON when it parses, raw text otherwise) beside `vendor_content_type` under `extensions.code: credprox.vendor_error`; `type` identifies the origin (`urn:credprox:errors:vendor` for rewrites; proxy-produced problems now carry `urn:credprox:errors:proxy`). Runs strictly on already-scrubbed bytes: registered after the §8.2 scrubber in the same `Stage.ShapeResponse`, an ordering the pipeline's stable sort makes structural, not conventional. Cap `CredProx:Errors:MaxNormalisedBodyBytes` (default 8192, positive enforced) bounds the buffered compressed bytes and the decoded form (a gzip bomb cannot decode past it into the document); over-cap, `HEAD`, `text/event-stream`, non-text/unknown content, declared charsets outside UTF-8/US-ASCII (review F1 — never re-encoded into the embed) and undecodable/chained encodings pass through **byte-identical, never truncated** (buffered prefix + unread remainder — the zero-length probe a copy loop opens with consumes no state). Opt-outs: `CredProx:Errors:Enabled=false` globally, route metadata `"CredProx.ErrorNormalisation": "off"` per route (case-insensitive, near-misses normalise). `CredProx:Errors` joins the fail-closed unknown-key topology. E16 extended: normalised vendor 404 on `/crm/...`, byte-as-written on the opted-out `/crm-raw/...`; ride-alongs: N2 cookie-value hardening (above-ASCII refused — headers travel Latin-1) and the PUBLISHING.md `http-cache --clear` runbook line. Adversarial pass before close | 1 day |
| M25 | — | GitHub public pivot (approved 2026-10-29): the source home becomes `https://github.com/GravLabs/cred-prox` — package metadata, SourceLink and every live link repointed; the PackageValidation baseline moves from LAN-feed restore to the published bytes committed under `build/baselines` (ADR-0001), so validation runs identically here and on a GitHub-hosted runner; the CI workflow tree becomes `.github/` with real GitHub Actions workflows; the tracked tree is scrubbed of live internal endpoints and machine-local config. The package registry is unchanged (nuget.org still deferred); no public API change, no version bump | 0.5 days |
| M26 | — | Live Azure/Entra validation (approved 2026-10-30; the plan is `docs/azure-live-test-plan.md`; **executed 2026-11-04**, evidence `docs/live-validation-report.md`): every Microsoft/Azure path proven against the maintainer's **production tenant** instead of fakes — secretless `DefaultAzureCredential` through CredProx against real ARM (P1), Entra client-credentials with scrub assertions against live 401→502 error bodies (P2), Key Vault as the **only** live secret source with rotation-by-overwrite and version-pipe recovery (P4), and one-command Bicep infra apply/destroy proven by a destroy→apply→re-run cycle with paired app-lifecycle scripts (P5, design 2026-10-31). Phase 3's OBO/inbound-token set was **dropped 2026-11-03** (M27, ADR-0002); live-issuer issuance attribution therefore stays fake-level. Consent-free by design (Azure RBAC, no admin consent), one tagged resource group + one `credprox-*` app registration, scripted teardown (role-grant-before-SP; vault purge with read-back), maintainer-present gate on every tenant mutation, local execution only — deliberately no real-tenant credential in public-repo CI secrets. Delivered `src/` delta: zero (the env-override fix was sample-side, disclosed as a finding). Security milestone: adversarial pass done before close — argv scratch-handling defects found and fixed, disclosures in the report | 1 day |
| M27 | — | Entra on-behalf-of removal (decision 2026-11-03, ADR-0002): `TokenExchangeMode.EntraObo` and the jwt-bearer form branch leave the library; `TokenExchange` keeps RFC 8693 as its only wire shape and the single-member `Mode` enum so existing config binds unchanged; a config naming the removed mode fails loudly at startup binding (test-pinned); scoped APICompat suppression cites the ADR; E14 sample (Rfc8693) and all other Azure features untouched | 0.5 days |
| M28 | — | Vendor config snippets (docs) (approved 2026-11-04, the §8.6 pick; scope: no throttling work, idempotency never wanted): `docs/vendors/` pages for ADP, Workday, Salesforce, ServiceNow, GitHub Apps (+ Microsoft Graph and Spotify, cheap from existing samples) — one complete `CredProx:` block per page using `secret:` references only, with auth model, required secret names, scopes and gotchas; every block is extracted by a test and bound + validated through the real fail-closed startup path (a misspelled key fails CI); vendor facts sample-traceable ("verified in sample EX"), cited to public vendor docs, or marked `UNVERIFIED:` — no guessed endpoints presented as fact; README Vendors index, CHANGELOG entry; no `src/` change | 0.5 days |
| M29 | — | Live Azure validation round 2 (approved 2026-11-04; **executed 2026-11-06** with the AME-region correction, evidence `docs/live-validation-report.md` Round 2): CredProx hosted **inside** Azure Container Apps (internal-only ingress, caller keys everywhere) under a **real user-assigned managed identity** — P5–P10 PASS on direct battery logs three times, incl. a full material+infra recreate cycle; Key Vault **PEM/PFX material** (not just secrets) drives the JWT-assertion, HMAC and mutual-TLS paths with pinned independent verifiers (P6–P8); P10 rotation witness on the **2-minute stub** per design decisions B+C (code default 59 unchanged; staleness bound is token lifetime × RefreshFraction, not ReloadInterval — documented library-wide); zero `src/` delta — the 17 fixes live in sample code and the live scripts; scripted teardown polled to read-backs, tenant verified empty; no throttling scope; adversarial pass scheduled | 1 day |
| M36 | — | ADP sample rebuilt to the original working certificate arrangement (2026-11-11, samples/docs/CI only — **zero `src/` delta**): OAuth client credentials with Basic client auth and the query-string grant kept verbatim; **one named mTLS connection presented on both the token call and the API calls**; certificate as a base64 passwordless PFX — the Key Vault certificate backing-secret format (PEM auto-detected); nginx with `ssl_verify_client on` enforces the certificate offline on both paths with the verified subject logged per path; wire shape recorded from the stub journal (same URL as the original; CredProx additionally sends the RFC 6749 form-body grant — real-vendor acceptance unverified); Key Vault variant on the stock provider — certificate object read via its backing secret, `ReloadInterval` explicit, live rotation reaching new connections without restart **witnessed offline** (transport-swap loopback stub, `attributes.updated` bump). New **E18 `samples/CallerApiKey`**: caller API keys as pure config — secret-backed SHA-256 store, 401 missing == 401 wrong with nothing echoed, key stripped before forwarding (journal-proven); ADP requires no caller key. Docs matched throughout (sample READMEs, samples index, `docs/vendors/adp.md`, plan §6); security pass runs on the candidate before acceptance | 1 day |
| M39 | — | Short-lived, scoped caller tokens for agents, **Entra-first** (approved 2026-11-15, ADR-0004, security milestone, next after the 0.10.0 release; the built-in issuer is deferred as an optional future enhancement, by owner decision): agents get Entra access tokens through managed identity or workload identity federation (no stored secret) with Azure.Identity, and CredProx validates them with the stock ASP.NET Core JWT bearer handler (any OIDC issuer works the same way). The client claim (`azp`/`appid`) must be listed in a defined caller's `TokenClientIds`; Entra app roles (`roles`) intersect the caller's named operation rules (never widen); an optional `MaxTokenAge` caps token age; revocation is Entra role/SP removal plus the existing per-caller kill switch. Modular: validation, signing keys, claims mapping and scope enforcement each sit behind one swap point (ADR-0004 "Swappable layers"). Headline example E19 with Entra setup; offline tests use a locally signed OIDC issuer; a live Entra run needs its own approval. Adversarial pass: algorithm confusion/`none`, tenant/issuer/audience, v1/v2 tokens, expiry/age/skew, role widening, unlisted clients, token leakage in logs/audit, caller keys unchanged | 1–2 days |
| M40 | — | Documentation cleanup (approved 2026-11-15, right after M39): README and docs lead with the most useful examples. Agent tokens (E19) first, then the other enterprise patterns (OAuth client credentials, mTLS/ADP, caller keys, GitHub App, token exchange). Spotify (E4) is removed (owner decision, 2026-11-15: not a useful example): the sample, its vendor page, and its CI, solution and test references. The only `src/` change is the removed-preset migration pointer: a credential that still names the 0.3 `spotify` preset is now pointed at `samples/OAuthKeycloak`, which shows the same mechanism (OAuth client credentials, Basic client auth) | 1–2 days |
| M41 | — | Test hardening (approved 2026-11-15, after M39/M40). Close the gaps found in the 2026-11-15 survey of the 0.10.0 CI coverage report (run 43765381059), the workflows and the sample smokes. In priority order: (1) **options no test exercises**: `TokenExchange` with request-body client authentication (`client_id`/`client_secret` in the form; every test and sample uses the Basic default), and HMAC `SHA384`/`SHA512` with the `HexUpper`/`Base64` encodings, each pinned against an independently computed signature; (2) **security-relevant paths**: the response scrubber's buffer-growth path (`SecretScrubber`: secret sets and chunks larger than the first rented buffer) and its exception-safety buffer return; separately, the scrubbing streams' (`ScrubbingStream`, `EventScrubbingStream`) flush, inner-EOF and concurrent-dispose guards, which need a dispose-race test rather than larger inputs; (3) **failure paths**: HMAC (unparseable canonical component, `bodyHash` without `BufferBody`, the `413 credprox.body_too_large_to_sign`), the token-exchange JWKS unreachable or malformed, a client-certificate rotation whose new secret cannot be read (keeps the current certificate), the expiry probe meeting an unusable certificate, and the M38 24 h cap on `TokenExchange` with a logger attached; (4) **samples CI never runs**: an offline smoke for E5 MicrosoftGraph (the README's headline example), E17 added to the examples build loop plus a CI step for its existing `--mode proxy --smoke`, E19 AgentTokens if M39 has not already added it, and a check that every `samples/*` project is in the examples loop so the list cannot drift again; (5) **docs bound by CI**: a test that binds the README and package-README hero snippet through the fail-closed startup path, as `VendorSnippetValidationTests` does for `docs/vendors`; (6) **thin smokes**: add at least one negative check (missing caller credential, or a scrubbed echo) to E8 GitHubApp, E9 HmacSigning, E10 CustomPlugin and E12 LoginExchange; (7) **record honesty**: the CI and nightly comments that promised live E4/E5 nightly smokes were corrected in M40; keep them true as (4) lands; (8) **comment hygiene**: remove review-process vocabulary (fold, verdict, ruling, finding ids, review timestamps) from `src/` comments, which ship in the packages, and say what the code does instead; (9) **items parked by earlier reviews**: the OAuth cache single-flight edge, the live-reload re-arm, key-hash rotation, header-dictionary path case-sensitivity, and the unreproduced `Overflow_SecretStraddlingFlushEdge` SSE flake (reproduce or explain each, fix or close with evidence); (10) **replace or remove a built-in**: survey every built-in stage and plugin point and check that a host can replace it or turn it off, not only add beside it; where it cannot, add the smallest standard swap point (DI replacement or an options switch) with tests (owner decision, 2026-11-16). Also in scope (owner, 2026-11-16): a time-boxed fuzz run in nightly (today nightly only compiles the harness). Not approved: a live Entra/Key Vault nightly against a dedicated test tenant (it needs an owner-provisioned tenant). Tests and CI only; a `src/` change only if a new test finds a bug (then RED first, fix, normal review). Coverage must not drop; every new pin is proven to bite (RED on a sabotaged build). Sequencing (owner, 2026-11-16): slice A (items 1-3) runs first; items (4)-(6) run after M42, because M42 rewrites the samples | 2–3 days |
| M42 | — | Minimal core + feature packages + production-shaped examples (ADR-0005; owner decision 2026-11-16, after M41 slice A). (1) **Caller-authentication seam**: the core's caller stage asks registered authenticators for a `CallerIdentity` plus scopes; the core keeps the operation allow-list and the intersection; with no authenticator registered and callers declared, the host refuses to start. (2) **Move the features out**, each package registering only through public seams (no `InternalsVisibleTo` between packages, no feature-to-feature dependency): `CredProx.OAuth` (client credentials, token exchange, JWT assertion; the token cache stays in the core, ADR-0005 revision), `CredProx.Hmac`, `CredProx.LoginExchange`, `CredProx.CallerKeys`, `CredProx.CallerTokens` (ADR-0004's guarantees unchanged: strict named rules, `MaxTokenAge` before mapping, the bearer token stripped), `CredProx.Operations` (throttling, resilience, health probes; caller budgets and the kill switch stay core policy, ADR-0005 revision). The core keeps the security floor: the YARP pipeline, destination allow-list, header hygiene, scrubbing, audit, kill switch, caller identity + operation allow-list, secrets, startup validation and static key. The JWT bearer, OpenID Connect and HTTP resilience dependencies leave the core. (3) **Examples rewritten as production hosts**: a short `Program.cs` registering only the packages it uses, plus config; no test harness or demo-only switches in `Program.cs`; each sample's smoke moves to a test project that drives it from outside. (4) Tests move with their code; coverage gates per package; every security test still passes unchanged in meaning; the adversarial pass covers the new seam. (5) Docs and CHANGELOG: the package-to-feature map and a one-line migration per feature. Breaking, as one minor release (0.12.0). **Done 2026-11-17** (main 952c2ac; ten packages; 18 samples are production hosts driven by `tests/CredProx.SampleSmokes`; unreleased: 0.12.0 needs the owner's go) | 3–5 days |
| M43 | — | After 0.12.0 (owner, 2026-11-18: all three approved). In order, one slice at a time: (A) **the attach-arm allocation drift**: bisect the 0.11.0 → 0.12.0 delta to the allocation behind +105…128 B per request on `OAuthCacheHit`, `OAuthCacheHitScrub` and `StaticKeyAttach`; remove it if that is small and behavior-identical, with a byte-budget pin, otherwise report the options. (B) **M41 items 4-8, re-scoped to the post-split tree**: what M42 already covered is recorded, not redone. Also the three small cleanups from the backlog: the stamp gate's bin without libraries, a guard against sample README output-block drift, and the `docs/benchmarks.md` results path. (C) **M41 item 9** (the parked edges) **and the time-boxed nightly fuzz run**. (D) **M41 item 10**: a survey of every built-in stage and plugin point for replace and turn-off, then the smallest standard swap points, with an ADR if a seam's contract changes. Tests and CI only, except where a new test finds a bug (RED first) or slice A or D needs a src change Progress: slice A done (2026-11-18); slice B done (2026-11-18); slice C done (2026-11-18): five parked edges closed, one of them a real defect shipped in 0.12.0 (a rotated literal caller KeyHash kept admitting the retired key until restart when caller config arrived with upper-cased keys; fixed), and nightly now fuzzes every target for a fixed time box, failing on a crash or hang and keeping the input. Post-C hygiene done (2026-11-18): main reopened as `0.13.0-dev` with a post-publish reopen-and-evict step in PUBLISHING.md, every CI job bounded by `timeout-minutes` sized from measured runs, and the nightly fuzz script safe to re-run locally (a findings tree it cannot clear stops the run with a named cause, never a fuzz verdict). Slice D done (2026-11-18): ADR-0006. A single service is replaced host-first, and each supported path is pinned by a test; a pipeline stage is extend-only; an optional stage is turned off only by its named switch; and `CredProx:Health:Enabled=false` now really turns health off. The answer for every built-in is in the `docs/extending.md` table. **M43 done 2026-11-18.** CI now runs the whole `CredProx.SampleSmokes` project once, which is also the first CI step to run the `PortUniqueness` guard | 3–4 days |
| M44 | — | **nuget.org readiness** (owner, 2026-11-19: put 0.13.x on nuget.org first, before 1.0). No account or key is needed for this milestone. (1) Audit every package's metadata against nuget.org's rules (license, readme, icon, project and repository links, tags, description, authors), and confirm every dependency resolves from nuget.org alone. (2) Do a dry run: restore and pack against nuget.org-only sources, with zero NU5xxx warnings. (3) Add a nuget.org route to PUBLISHING.md beside the registry route (an API key scoped to push `CredProx*` in machine-local config; versions cannot be deleted, only unlisted). (4) Update the install instructions in every README. If the audit changes package bytes, the first nuget.org version is 0.13.1; otherwise the published 0.13.0 bytes go as-is. The publish itself waits for the owner's account, key and word. **Done 2026-11-19** (readiness): every package passes nuget.org's readme and metadata rules, the release notes now carry the version (pinned by a test), the packages restore from nuget.org alone, and PUBLISHING.md has the nuget.org route. Packed bytes changed, so the first nuget.org version is 0.13.1. Owner choices still open: icon, authors display, per-package tags, and prefix reservation at account creation | 1 day |
| M45 | — | **Production readiness, toward 1.0** (owner, 2026-11-19). (1) A full internal adversarial review of the shipped surface, in the security-milestone style (secret handling, header hygiene, caller admission, signing, scrubbing, config fail-closed, dependency audit). Each finding is fixed RED-first. The record says it is an internal review, not an external one. (2) Multi-instance guidance: each instance keeps its own token cache (owner decision); document the vendor-rate and rotation consequences. No shared cache. (3) A sustained-load soak at release shape, with the numbers recorded. (4) A production checklist page plus a credential-rotation runbook and an upgrade guide. (5) A public API review that lists what must change before the `[Experimental]` markers come off at 1.0. Progress (2026-11-19): (1) done. The internal review found 1 High (credential-acquisition HTTP followed redirects, so forged signing keys or tokens could be accepted; it affects every published release with those paths), 2 Medium (JSON-escaped credential echoes were not scrubbed; silent scrubber pass-through classes), 2 Low and 4 Info, and no Critical. All of them are fixed or documented and merged (691a484), patch-safe with no new public API. Deferred to 0.14: a fail-closed scrubbing option, stripping the caller's own Authorization/Cookie by default, and stripping the authorize-URL query. (3) done: a 4 h soak at the security-fix source (2026-11-19, 19:09-23:09Z): 993,599 requests, every one authenticated and proxied to the stand-in vendor (k6 checks 993,599/993,599, proxy-log forwards equal to iterations, zero host-side refusals or caller-auth failures, zero secret-scan hits). An earlier run the same day was void: its load script sent the wrong caller-key header, so every request was refused 401 and nothing was proxied, and the gate then could not tell; the gate now fails unless each request succeeds and reaches the vendor. Release prep adds a short soak at the release tip. (5) done: of the 158 public experimental types, 129 freeze, 16 change first and 13 go internal in 0.14 (reconciled 2026-11-20; the 16 include seven public classes whose constructors take a type going internal: each keeps its public type, its constructor becomes internal, and the DI-activated ones move to factory registrations that still dedupe host-first). (2) and (4), the docs, are in progress | 3–4 days |
| M46 | — | **Live sample validation** (owner, 2026-11-19: accounts provided later, for every vendor sample except ADP). One on-demand live test per vendor sample (GitHubApp, AiGateway, MicrosoftGraph/AgentTokens/AzureContainerApps on the Azure tenant), run by manual dispatch and never in per-push CI. Each test skips loudly without its secrets. Evidence goes in the live validation report. ADP stays on stand-ins, and its README says so. The scaffold can be built before the accounts arrive; the proof needs them | 2 days + account time |
| M47 | — | **Deferred security hardening for 0.14.0** (owner, 2026-11-20: start 0.14.0). Three items deferred from the M45 internal review, each RED-first, as a security milestone with an adversarial pass. (1) An opt-in fail-closed scrubbing option: a response whose body the scrubber cannot inspect (non-text, missing media type, unknown or chained content encoding) is refused with a problem response instead of being forwarded. The default stays forward-and-warn. (2) The caller's own `Authorization` and `Cookie` headers are removed before forwarding on every route by default. A route keeps them only through a named per-route switch (ADR-0006: a switch that says off is off). (3) A provider-supplied authorize URL is relayed only if no query parameter carries a registered secret value or a known secret name such as `client_secret`; otherwise the request is refused. The query itself is kept, because authorization-code flows need `client_id`, `redirect_uri` and `state`. CHANGELOG lists each item as changed behaviour in user terms. Done (2026-11-20, merge 7301fb0): the fail-closed option also refuses a declared charset the byte matcher cannot read (an exact list of readable charsets), a refused 2xx/3xx answers 502 and a vendor error keeps its status, and a bodiless response is never refused; the authorize-URL guard scans the whole URL. | 2–3 days |
| M48 | — | **The public API surface for 1.0** (the M45 unit-6 review, reconciled 2026-11-20): of the 158 public experimental types, 129 freeze, 16 change and 13 go internal. The 16 changes are eight confirmed defects, `CredProxRequestState` (its `Destination` property goes internal with `DestinationEntry`) (the `ICallerStore`/`CallerKeyMatch` namespace, `LoginExchangeOptions.Lifetime`→`DefaultLifetime`, the `TokenExchangeOptions` audience split with `Audience`→`InboundAudience`, and the rest), plus seven classes whose constructors become internal; the DI-activated ones move to factory registrations that still dedupe host-first. Breaking, but only for `[Experimental]` types, with a CHANGELOG migration table. Package validation runs with the breaks suppressed one by one and each suppression named. `CredentialRequestContext.CachePartition` stays settable (2026-11-20): the credential provider writes it during the call and the core reads it once on return, so it gains a doc sentence, not a break. Done (2026-11-20, merge 3afcadb): 146 public types remain; the public-surface diff against the published 0.13.1 bytes holds only the ruled changes plus the three M47 additions; each intended break has its own suppression entry; the config-key renames are refused by name at startup; a host-defined caller policy is kept in either order. | 3–4 days |
| M49 | — | **Six packages and one entry point** (owner, 2026-11-20, for 0.15.0; ADR-0007). (1) Ten packages become six, grouped by the outside libraries they bring: the core absorbs caller keys, HMAC and login exchange; `CredProx.Identity` holds OAuth and caller tokens; `CredProx.Azure` (renamed from AzureKeyVault) holds the TokenCredential type; Operations, Abstractions and Testing keep their scope. (2) A feature inside the core works from configuration with no setup call. (3) A host with no callers registers no authentication scheme or policy; a caller with no way to authenticate, and a credential type whose package is not set up, refuse startup by name. (4) One entry point: the configuration is passed once, and each add-on package adds one chained call. (5) Host types in `CredProx`, every plugin seam in `CredProx.Abstractions`; only the setup methods a host or plugin author needs stay public. The first unit is the API sketch, approved before the build. Breaking for experimental APIs only, with a CHANGELOG package map and before/after setup code for every sample. | 4–5 days |
| M50 | — | **Usage metering per caller and vendor** (owner, 2026-11-22: "just #1, the usage metering, to be added after we complete our current work"; starts after M46 closes and the User-Agent fix ships). CredProx emits OpenTelemetry metrics on its existing meter, so an owner can see who uses which vendor, and how much, without a paid gateway analytics tier. (1) Per forwarded request: a request counter and request/response byte counts, tagged by caller id, credential/vendor name, route and status class. Never tagged by key, token, path parameters or anything secret, and tag cardinality bounded by configuration, not by traffic. (2) LLM token usage, opt-in per route: input and output token counters read from the provider's own usage report in the response (Anthropic non-streaming `usage` and the streaming `message_start`/`message_delta` events). A response that carries no usage is counted as unmetered, never guessed. Reading usage must not buffer a streamed response or change what the caller receives. (3) Docs: a metrics reference page and a sample showing the counters in a local OTel exporter. (4) Tests: unit cells per counter and tag, a cardinality guard, a streaming cell proving bytes reach the caller unchanged, and the AiGateway live run extended to assert one metered request with non-zero tokens. Out of scope: spend caps (enforcement stays with the existing request budgets), cost in currency, any storage or dashboard. | 1-2 days |
| M51 | — | **Vendor guides for popular services** (owner, 2026-11-22: "add the guides and azure openai sample after m50"; starts after M53). One page each in docs/vendors/, in the existing format: auth model, the CredProx credential type it maps to, one complete copy-paste `json credprox-snippet` block with `secret:` references only, required secret names, scopes or audiences, and gotchas. Pages: (1) OpenAI (`StaticKey`, Bearer); (2) Slack (bot token, `StaticKey`); (3) Stripe (secret or restricted key, `StaticKey`); (4) Atlassian Jira/Confluence (Basic with email and API token: first confirm the existing types express a Basic header; if not, the page says so and names the plugin route instead of inventing config); (5) Google APIs (service-account JWT exchanged for an OAuth token, `JwtAssertion`). Every snippet passes `VendorSnippetValidationTests` (real fail-closed startup binding) and the docs index lists the pages. No new code and no live runs. Each gotcha comes from the vendor's own docs, cited on the page. | 1 day |
| M52 | — | **Azure OpenAI sample** (owner, 2026-11-22; starts after M51). A new sample, samples/AzureOpenAI: callers reach an Azure OpenAI deployment through CredProx, which authenticates with an Entra token from a managed identity or the az sign-in (`TokenCredential`, scope `https://cognitiveservices.azure.com/.default`). There is no API key anywhere. Meets the example quality bar (§6): README, offline stand-in, smoke script, SampleSmokes cells, per-caller allow-lists naming the deployments a caller may use. Live test: a vendor `azureopenai` in scripts/live-run.sh, same discipline as M46 (create and destroy with read-backs, leak scan, numbers-only PASS line, the zero-billable form by default). Creating the Azure OpenAI resource is a paid resource in the owner's subscription and needs the owner's go-ahead before the first live run. | 2 days + live time |
| M53 | — | **AgentTokens with a real agent on Anthropic** (owner, 2026-11-22: "i want the existing agent token example to use anthropic"; moved here from M52, which stays a plain Azure OpenAI sample; starts after M50, before M51). samples/AgentTokens gains a small real tool-calling LLM agent as its client. The agent holds only its own Entra token (the existing caller-token path, ADR-0004). Its model calls go to Anthropic through CredProx, which holds the Anthropic key (the AiGateway credential shape), so the sample upstream becomes Anthropic instead of the placeholder destination. At least one tool call reaches a second route through CredProx under the same token. The live run proves, end to end: (1) the agent's Entra token is admitted as its caller, and an unmapped app token is refused with 401; (2) the model call and the tool call both pass the agent's allow-list, and a disallowed tool is refused with 403, which the agent sees; (3) the caller's bearer never reaches Anthropic, and no secret is reachable from the agent process (leak scan over its environment, logs and transcript); (4) the M50 usage counters attribute the agent's Anthropic tokens to its caller. The agent is a sample client, not library code: no new package, no core change. The offline smokes keep a stand-in for Anthropic. Each live run makes a few billable Anthropic calls on the owner's API credits, so the first live run needs the owner's go-ahead. | 1.5 days + live time |
| M54 | — | **Foundry Local examples** (owner, 2026-11-23: "microsoft just release foundry local. i want to provision on the best machine and I want to add examples against it"; host = the GPU machine behind the shared local engine, provisioned by its owners, not by this team; starts after M53). Step 0, before any design: verify at the source, Microsoft's own docs and release notes, what the shipped Foundry Local actually offers on that machine: OS and GPU support, the HTTP endpoint shape (OpenAI-compatible chat completions, streaming, tool calling, the `usage` report), bind address and authentication, and which models fit the GPU headroom. Record the findings with links; anything unverified stays out of the samples. Then three examples, all sample-side plus one add-on reader, no core change: (1) **Local AI gateway**: an AiGateway-shaped sample whose upstream is Foundry Local. Per-caller keys and operation allow-lists in front of a local model. M50 metering gains an OpenAI-format usage reader (`usage.prompt_tokens`/`completion_tokens`, and the final streamed chunk when the endpoint reports usage) in CredProx.Operations behind the existing `IUsageReader` interface, with the same trust rules as the Anthropic readers (documented shape only, non-positive counts treated as not reported). (2) **Agent on a local model**: the M53 agent pattern (its own Entra token only, tools through CredProx, a disallowed tool refused with 403) with Foundry Local as the model, so a live run costs nothing per call. (3) **Local with cloud fallback**: one CredProx front, with the local model by default and a cloud model (Anthropic) for named callers or operations, chosen by config routes and allow-lists, not by new code. Live runs go against the provisioned endpoint over the private network only. Fallback live runs make a few billable cloud calls and need the owner's go-ahead. If Foundry Local's endpoint has no authentication, the README says CredProx is then the only gate and the endpoint must not be reachable except from the CredProx host. | 2.5 days + live time |
| M55 | — | **Scope inside the JWT assertion, for Google** (owner, 2026-11-24: "1 yes", to making the built-in `JwtAssertion` work for Google service accounts; it runs before M52). M51 found that Google requires `scope` inside the signed claim set, while `JwtAssertionProvider` mints `iss`/`aud`/`exp`/`iat`/`jti` (plus `sub` when `Subject` is set) and sends `Scope` only as a form parameter. Add one opt-in option on `JwtAssertionOptions` that places the configured `Scope` in the claim set as `scope`. The default stays off, so every existing config keeps today's exact bytes. A narrow option, not a general extra-claims bag: that bag could override the reserved claims. When the option is on, the token request carries only what Google documents: whether `scope` stays in the form is decided from Google's own docs and cited. Fail closed at startup when the option is on but `Scope` is empty. Tests: claim-set cells for both settings, the default-bytes pin, the startup refusal, and an offline Google-shaped token stand-in that accepts only a scope-in-claims assertion. The `docs/vendors/google.md` page becomes a working snippet that passes `VendorSnippetValidationTests`, and the CHANGELOG `[Unreleased]` entry names the option. It is security-relevant (the JWT signing family, M9), so it gets an adversarial pass. No live run: no Google service account exists. | 1 day |
| M56 | — | **Production-readiness evaluation before nuget.org** (owner, 2026-11-25: "i want to do more testing and evaluation of all the features and examples, complete end-to-end before publishing. all considerations for production release."). Rulings the same day: live vendor runs on free tiers only; a fresh internal security pass, stated as internal; the first nuget.org version stays 0.x with the API experimental. Slices, one at a time, each re-derived by the checker: (1) **coverage map**: every feature (credential types, caller admission, destinations, operations, metering, scrubbing, config validation) and every sample, against the strongest evidence it has (unit, offline smoke, real container, real vendor), naming every gap, plus code coverage below the package totals (per-file line and branch, and every uncovered line and branch in the security-critical areas listed and classified; owner, 2026-11-25: "make sure code/test coverage is also thorough"); (1b) **mutation testing** on the security-critical areas (Stryker, as in M31), so coverage that executes a path without asserting its outcome is found and fixed; (1c) **scrubbing survivors**: tests that kill the real surviving mutants slice 1b measured in the scrubbing code (scrubbing scored 75 %, 191 survivors, mostly constructible inputs); (1d) **remaining survivors**: the usage-reader families slice 1c leaves (exact-name metering, zero and negative counts, stale reads in the drain window, event-line parse shapes), then any real scrubbing survivors still open; (2) **fresh-user run-through**: follow the README, each sample README and each vendor guide from zero, outside the repo, on published packages only, and fix every step that does not work as written; (3) **security pass on everything since M47** (metering and the usage readers that parse untrusted vendor bodies and streams, `ScopeInAssertion`, the agent sample), with fuzz targets for the readers; (4) **release-shape soak with metering on, plus failure drills**: vendor slow, down and 5xx, token endpoint failure, Key Vault outage, bad config on reload, restarts, and a secret scan of logs under every failure; (5) **live vendor runs**: re-run the proven vendors at the evaluated build; add OpenAI, Slack, Stripe (test mode), Google and Atlassian on free accounts the owner creates; Salesforce, ServiceNow and Workday get a docs-accuracy check; ADP is marked unverified; (6) **release hygiene**: dependency licence inventory and SBOM, package signing, a versioning and support policy, and the checks not verified at publish (debugger step-through, symbol-package download). Output: a go/no-go report with every finding fixed or explicitly accepted. | TBD after slice 1 |
| M57 | — | **Azure Data Factory example** (owner, 2026-12-01: "my original usage for this library was to make data pipeline easier to implement by abstracting uncommen authentication mechanisms. can we create an example using azure data factory?"). `samples/DataFactory`: a Data Factory pipeline calls CredProx with its own managed identity (an Entra caller token, with an app role per pipeline) and CredProx performs the vendor's uncommon auth, so the factory stores no vendor secret and needs no glue code. Two vendor shapes, the owner's pick: a session login (`LoginExchange`) and OAuth plus a client certificate on both hops (ADP-style). Deliverables: the CredProx host, importable Data Factory artifacts (managed-identity REST linked service, dataset, paginated Copy into storage), a Bicep deploy kit, offline tests that drive the host with Data Factory's request shape against stand-in vendors, and one live Azure end-to-end run (owner chose it; the resource list and cost are confirmed with the owner just before the first deploy) | **Done** (2026-12-02): offline sample merged; live Azure end-to-end run passed (all pages from both vendors landed in ADLS; anonymous and wrong-audience calls refused; certificate-less handshake refused at the stand-in); seven kit defects found by the deploy fixed |
| M58 | — | **Power BI / Power Query example** (owner, 2026-12-01: "add examples for power bi / power query and per-customer SaaS integrations"). `samples/PowerBI`: a Power Query `Web.Contents` source reads a vendor with an awkward sign-in through CredProx, so the report holds no vendor secret. Route available today: Power Query's Web API key credential mapped to a CredProx caller API key, one key per report or workspace with its own operation allow-list. The Entra organizational-account route is assessed from Microsoft's documentation: Power Query discovers it from a `401` carrying a `WWW-Authenticate: Bearer authorization_uri=...` challenge, which CredProx does not emit today; if confirmed, that challenge is a separate library feature for the owner to decide. Deliverables: the host, the M query, refresh notes for the Power BI service (gateway or direct), offline tests that replay Power Query's request shape, and an owner hands-on step in Power BI Desktop | **Done** (2026-12-02): offline sample merged (header caller key with its own operation allow-list, paginated session-login vendor, M query); the ApiKeyName query-string route moved to M61 and the Entra bearer challenge to the backlog (owner decisions); the Power BI Desktop hands-on step remains for the owner |
| M59 | — | **Per-customer SaaS integration example** (owner, 2026-12-01, same request). `samples/SaaSConnector`: one backend service acts for many customers, and each customer has its own vendor instance and OAuth client. The service names the customer per request (a partition), CredProx resolves that customer's instance URL from an allow-listed templated destination and that customer's credential, and the token cache keeps customers apart. Shows onboarding a customer by configuration reload with no restart, offboarding with the kill switch, and witnesses that one customer can never receive another's token or reach another's instance. Builds on `samples/PerCallerCredentials` (per-caller accounts) without repeating it. Offline sample and tests | **Done** (2026-12-02): offline sample merged; per-request customer partition with fail-closed allow-lists, config-reload onboarding and offboarding, and vendor-journal witnesses that one customer's token never reaches another customer's instance (including crafted paths evaluated at the vendor) |
| M60 | — | **Workload identity federation example** (owner, 2026-12-01: "I want examples using managed identity and workload identity federation"). `samples/WorkloadIdentityFederation`: CredProx running outside Azure obtains Entra tokens with no stored secret, by presenting its platform's own identity token to an Entra app registration that trusts it through a federated identity credential (the `TokenCredential` type, with Azure.Identity's workload-identity or client-assertion credential). Variants: GitHub Actions OIDC, which is also the live demo (a workflow job starts CredProx and calls an Entra-protected API, at no cost beyond a one-time app registration), and Kubernetes or AKS projected service-account tokens (token file). Cross-tenant access through a federated credential is covered in the README. Also: the root README Examples table gains rows pointing at the existing managed-identity samples (`MicrosoftGraph` secretless mode, `AzureOpenAI`, `AzureContainerApps`) and the Key Vault client-secret sample (`MicrosoftGraph`), which already cover those requests | **Done offline** (2026-12-02): GitHub Actions OIDC and AKS token-file variants through the TokenCredential type with offline stand-ins; the GitHub Actions live demo is written and waits on a teardown-script fix and the owner's word |
| M61 | — | **Caller key from a query-string parameter** (owner, 2026-12-02: "2 yes", answering the M58 finding). Power Query's Web API key credential (`Web.Contents` `ApiKeyName`) keeps the key out of the report but sends it as a named URL query parameter, while CredProx reads caller keys from headers only. A caller-key option, off by default and opted into per caller, accepts the key from a named query parameter and removes that parameter before forwarding. Same hashing, key ids and expiry as the header path; the query-string presentation is documented as weaker (URLs reach logs) and refused unless enabled. Tests: the parameter is accepted only where enabled, is never forwarded, never logged and never echoed in a problem response; the header path is unchanged. The M58 sample gains the governed `ApiKeyName` route once this lands | **Done** (2026-12-02): opt-in per caller; configured names restricted to URL-unreserved characters (an encoded name could otherwise let the key reach the vendor); the parameter is stripped before forwarding and never logged or echoed; the Power BI sample uses the ApiKeyName route |
| M62 | — | **Dependency patch for 0.17.1** (owner, 2026-12-10: "yes queue it for tomorrow after markets open"). No public API change. Raise the `Microsoft.Extensions.*` minimum versions from `9.0.0` (the .NET 9 line, out of support since 2026-11-10) to the latest .NET 10 patch: Http, Http.Resilience, Hosting.Abstractions, Diagnostics.HealthChecks and Configuration.FileExtensions; `Http.Resilience` matters most because it is not in the shared framework. Raise `Microsoft.IdentityModel.*` 8.12.0 to the latest 8.x. Re-check the `Azure.Core` 1.44.1 pin against the `Azure.Identity` collision noted in `Directory.Packages.props`, and move it only if the two can move together. Take the in-major test and sample tool updates (FsCheck, Testcontainers, OpenTelemetry). The major test-tooling jumps (xunit runner 4, coverlet 10, Test.Sdk 18) stay with the xunit v3 backlog item. Gates: full battery, APICompat zero `CP000x`, vulnerable-package scan, SBOM and licence check | **Done** (2026-12-11): Microsoft.Extensions on the latest 10.0 patch (Http.Resilience 10.0.0; the 10.x line continues past it — 0.18.1 moves it to 10.11.1); Azure.Core 1.65.0 and Azure.Identity 1.21.0 moved together with no collision; in-major test and sample tools. `Microsoft.IdentityModel.*` stayed at 8.12.0: 8.25.0 adds a `Microsoft.Bcl.Cryptography` 10.0.2 dependency, which carries GHSA-jhxf-6qff-p2jg (high), while 8.12.0 has no such dependency. The hold ended at 0.18.1: 8.26.0 declares `Microsoft.Bcl.Cryptography` 10.0.16, clear of the advisory, so IdentityModel moves to 8.26.0 there. No public API change |
| M63 | — | **.NET 11 support** (owner, 2026-12-10: "start a new milstone after to add support for .net 11"; starts after M62). The six packages multi-target `net10.0;net11.0`: .NET 10 stays supported (LTS to 2028-11) and nothing is dropped. Framework-dependent references resolve per target (the .NET 10 line for `net10.0`, the .NET 11 line for `net11.0`). The test projects run on both frameworks locally and in CI; samples stay on `net10.0` unless one is chosen to show `net11.0`. Prerequisite: the .NET 11 SDK on this machine and in CI (the owner confirms the install first). The minor-versus-patch decision is proposed with its reason at release time (owner rule: the smallest bump unless there is a reason) | **Done** (2026-12-11): the six packages ship `lib/net10.0` and `lib/net11.0`, each with its own dependency group (Microsoft.Extensions 10.0.x for net10.0, 11.0.x for net11.0; .NET 11 carries Hosting.Abstractions in its shared framework, so the net11.0 group omits it); unit, security and conformance suites pass on both; CI installs both SDK lines; the SDK pin moved to 11.0; APICompat zero against 0.17.0 on both targets; consumer apps on each framework select their own build |
| M64 | — | **Validate the four open security-audit leads** (owner, 2026-12-28: "yes, schedue it"). The release security audits carried four needs-validation leads since the first deep audit; each is settled by a deterministic offline test that shows whether the problem is real, and any real one is fixed: (1) a caller's held inbound request windows are not bounded by the per-caller budget; (2) the consent problem's `authorize_url` is validated as a parsed URI but returned as the provider's raw string; (3) throttle pause waiters queue before the limiter, outside `QueueLimit`; (4) request bodies measured for signing are capped per stream with no aggregate cap. A fix keeps existing working configurations behaving the same, or the owner decides first. Ships as a patch (0.18.2) with the per-release security audit | Done — four leads settled and fixed, three limits on by default, case-variant query key stripped; shipped in 0.19.0 |
| M65 | — | **Code quality and edge cases** (owner, 2026-12-28: "clean minimal code with minimal complexty that is easy to maintain and improve. DRY / SOLID", plus "a pass for additional edge cases that were previously missed"). A whole-library review (duplication, complexity, single responsibility, consistency, stale or internal comments) and an edge-case hunt (inputs, numbers and time, configuration and reload, concurrency and lifetime, error paths) produce ranked findings; the worthwhile, behaviour-preserving refactors land with the existing suites as the safety net, and each real edge case gets a test that fails first and a fix. Public API stays compatible unless the owner decides otherwise. A code standards page (docs/code-standards.md) records the rules the codebase follows | Done |
| M66 | — | **Documentation for people and AI tools** (owner, 2026-12-28: "yes all 7"). (1) A configuration reference generated from the code and checked in CI; (2) an error-code catalogue for every `credprox.*` problem type: meaning, cause, fix; (3) an architecture and how-it-works page (the request path, the token cache, live reload and the completeness hold, linked to the ADRs); (4) `llms.txt`, `llms-full.txt` and `AGENTS.md`; (5) internal project records move from the user docs to `docs/project/`, with a docs index; (6) every sample README follows one shape (what it shows, when to use it, run it, expected output, configuration, production notes); (7) README additions: how it works, a curl call in the quick start, when not to use CredProx, and links to the new pages; (8) a secure hosting guide (owner, 2026-12-28: "include a sestion of security precaution that need to be taken when hosting such as vnets, etc."): network isolation (private ingress only, VNets or subnets, private endpoints to Key Vault and other stores, no public endpoint unless intended), outbound restriction to the vendor hosts in use (firewall or egress allow-list, DNS), TLS and trusted forwarded headers, identity for the host (managed identity or workload identity, least-privilege Key Vault and vendor scopes), protecting health and metrics endpoints, secret rotation, logging and audit retention, rate limits and the kill switch, container hardening, patching (the daily dependency watch), and monitoring the rejection metrics; with Azure and generic Kubernetes examples, cross-linked from production.md and SECURITY.md. Every example and key is checked against the code | Done — configuration reference, error catalogue, architecture page, files for AI tools, docs index, sample READMEs, README additions and the secure hosting guide; shipped in 0.21.0 |
| M67 | — | **WebSocket and connection-upgrade support check** (owner, 2026-12-30: "yes add websocket testing to a future release"). Prove whether WebSocket and other connection upgrades pass through with caller auth and credential attach on the upgrade request; say what the scrubber, metering and throttling do on an open socket; add E2E tests against a WebSocket stand-in and a sample if it works; document anything unsupported | Done — shipped in 0.23.0: upgrades pass through with caller authentication, the allow-list and credential attach; refused with `credprox.upgrade_refused` while scrubbing is on (ADR-0011); WebSocketEcho sample |
| M68 | — | **Free analysis toolchain** (owner, 2026-12-31: "no paid external reviews, find other agents, skills tools to help audit/analyze"; "let's skip cloud services"). CodeQL on GitHub (extended queries), the full .NET security and reliability analyzers plus Meziantou.Analyzer and Roslynator as build-only packages with every finding an error and reasoned per-tree treatment, and CI jobs for OpenSSF Scorecard, OSV-Scanner, gitleaks and a ZAP baseline scan; every GitHub Action pinned by SHA | Done — shipped in 0.23.0 with the fixes from a full deep security audit |
| M69 | — | **`CredProx.AI` add-on package** (owner, 2027-01-01: "add a milestone for 0.24 as a dedicated package"; "yes move metering and name it CredProx.AI"). A seventh package built only on the public extension points, no core feature changes (§3.8, ADR-0012): a per-caller model allow-list, credential key pools that rotate past a key the vendor rate-limited, and token-usage metering moved here from `CredProx.Operations` (breaking, with an upgrade note). Token budgets come after M71 (they need shared state and a usage hook). Security milestone: adversarial review and a full deep audit before release | Planned — 0.24.0 |
| M70 | — | **`CredProx.Aws` add-on package** (owner, 2027-01-01, next milestone after 0.24.0). AWS Signature Version 4 request signing as a credential type (§8.1), with credentials from static keys, the default AWS credential chain or an assumed role; the body hashed under the existing body cap; a sample against a SigV4 stand-in and an Amazon Bedrock example for the AI gateway use case | Planned — 0.25.0 |
| M71 | — | **Shared state for multi-instance hosts** (owner, 2026-12-31: "we should support both, as extensible as possible"; 2027-01-01: next milestone after 0.24.0). Pluggable abstractions for the token cache, rate limits, budgets and circuit state; in-memory stays the default; a `CredProx.Redis` package implements them (distributed token cache via `HybridCache`/`IDistributedCache`, shared limits) | Planned — 0.25.0 |
| M72 | — | **Pilot**: run CredProx in a real deployment end to end and fix what it finds | Planned |
| M73 | — | **API freeze and 1.0**: remove `[Experimental]` from the plugin contract, lock the package validation baseline | Planned |

Total: about **23–25 focused days (roughly five weeks)**. About half of that is tests, examples
and documentation. Each preview is usable on its own, so going straight to the 0.3 scope does not
mean waiting five weeks for anything usable.

---

## 8. Feature analysis beyond the first release

Features marked **(in 0.3)** below are now part of the first release (§4); they stay listed here
for the analysis.

Grouped by theme, with an estimate of value, effort, and which hook each uses. "Value" is relative
to CredProx's positioning, not general usefulness.

### 8.1 More credential types

| Feature | Description | Value | Effort | Hook |
|---|---|---|---|---|
| JWT client assertion (`private_key_jwt`) **(in 0.3)** | Sign an assertion with a key/cert; Salesforce, Google, Entra, many enterprise IdPs | High | S | Request |
| HMAC request signing **(in 0.3)** | Configurable canonical string (method, path, timestamp, body hash), algorithm, header layout. Covers a long tail of SaaS APIs | High | M | Request (needs body buffering) |
| AWS SigV4 | Proxy to AWS services / API Gateway without SDKs in consumers | Medium | M | Request (`CredProx.Aws`) |
| Token exchange (RFC 8693) **(M14 — design §3.6; Entra on-behalf-of removed in M27, ADR-0002)** | Exchange the **caller's** inbound token for a downstream token. Moves CredProx from machine-only to user-delegated | High | M | Request |
| Refresh-token grant with stored refresh token | For vendors that only offer authorization-code flows; CredProx holds and rotates the refresh token | Medium | M | Request + secret write-back |
| Session cookie login **(M23)** | **Done** — `LoginExchange` gained `Location: Cookie` placement: the captured session cookie is replayed as the whole `Cookie` header (replaced, never merged, so caller cookies never ride along), extraction and placement are independent, and the generic Cayuse successor is example E16 `samples/SessionCookie` | Medium | S | Request |
| DPoP (RFC 9449) | Sender-constrained tokens; generate a DPoP proof per request. Forward-looking for FAPI / open banking | Low–Med | M | Request |
| NTLM/Kerberos to on-prem | Proxy modern callers to Windows-auth internal systems | Low–Med | S | Connection (`handler.Credentials`) |
| Duende backend | `ITokenCache` backed by Duende.AccessTokenManagement for teams already licensed | Low | S | Add-on |
| Key Vault certificate formats for JWT signing **(future, owner 2026-11-20)** | The JWT-assertion signing certificate accepts only a passwordless base64 PFX. Reuse the mTLS certificate loader so it also takes a PEM certificate with its key (Key Vault's PEM content type, keeping the thumbprint header Entra certificate login needs) and a password-protected PFX; add ES384/ES512 for P-384/P-521 keys. The mTLS client certificate already takes PFX and PEM, RSA and EC, with or without a password | Medium | S | Request (`CredProx.Identity`) |
| Non-exportable / HSM-held signing keys **(future, owner 2026-11-20)** | Sign assertions through the Key Vault keys API instead of holding the private key, for certificates marked non-exportable. JWT assertions only: mTLS needs the private key locally | Low–Med | M | Request (`CredProx.Azure`) |

### 8.2 Caller identity and least privilege

| Feature | Description | Value | Effort | Hook |
|---|---|---|---|---|
| Inbound API-key auth scheme **(in 0.3)** | ASP.NET Core has none built in. Hashed keys, key ids, expiry, rotation; plugs into YARP's per-route `AuthorizationPolicy` | High | S | ASP.NET auth handler |
| Per-caller credential mapping **(in 0.3)** | Caller A uses vendor account X, caller B uses Y (e.g. per business unit). Partition source `caller:` alongside `header:` | High | S | Request |
| Per-caller operation allow-lists **(in 0.3)** | Method + path patterns per caller (e.g. analytics callers read-only). Finer than route matching | High | M | Request |
| Short-lived scoped caller tokens **(M39, planned)** | Agents present a short-lived Entra (or any OIDC) access token instead of a long-lived caller key; managed identity or workload identity federation means the agent holds no secret; Entra app roles only narrow the caller's operation rules. ADR-0004 | High | S–M | ASP.NET auth handler (JWT bearer) |
| Built-in caller-token issuer **(optional, future)** | For teams without an identity provider: a standard OAuth 2.0 client-credentials endpoint where a caller trades its caller API key for a minutes-long token, which allows per-run scope narrowing. It plugs into the M39 validation path as one more token source; deferred by owner decision (2026-11-15). ADR-0004 | Medium | S | Endpoint + JWT bearer |
| Entra bearer challenge for Power BI sign-in | Backlog (owner, 2026-12-02): a `401` carrying `WWW-Authenticate: Bearer authorization_uri=...` so Power Query's "Organizational account" sign-in could discover the tenant and present the analyst's Entra token as a caller token. Microsoft's published docs do not confirm Power Query discovers it; build nothing until a hands-on Power BI Desktop test shows it does | Medium | S | — |
| Placeholder substitution | Caller sends `Bearer {{credprox:adp}}` or a placeholder in a header; proxy swaps in the real secret. Lets tools that insist on "having a key" work without one | Medium | S | Request |
| Response secret scrubbing **(M20, M22)** | **Done** — values the pipeline injected (raw and URL-encoded, including the refresh replacement) are removed from what upstream reflects back: response headers and text-like bodies stream through a cross-chunk byte matcher; `text/event-stream` scrubs per event (M22) so streaming latency survives; gzip/deflate/br of eligible types are decoded, scrubbed, forwarded decompressed (`Content-Encoding` dropped); default-on per response, host opt-out `CredProx:Scrubbing:Enabled=false`; binary/unknown bodies, undecodable encodings (zstd), and secrets split across SSE event boundaries are the documented pass-through residues; a body with a non-UTF-8 declared charset is a pre-M24 blind spot (patterns try the raw, UTF-8, and encoded forms — UTF-16's interleaved bytes never match) and such bodies pass through byte-identical; M24's charset gate keeps this scoped rather than widened | Medium | M | Response (`Stage.ShapeResponse`) |

### 8.3 AI agent egress (positioning opportunity)

Agents running MCP tools or HTTP calls are the fastest-growing consumers of third-party APIs, and
"never give the agent the key" is the security principle vendors now push. CredProx already fits:
the agent calls `https://credprox/salesforce/...` with only a CredProx caller key. Additions that
make this explicit:

| Feature | Description | Value | Effort |
|---|---|---|---|
| Agent profile docs + sample **(M21)** | **Done** — example E15 `samples/AgentEgress`: MCP server / agent → CredProx → Salesforce-shaped vendor holding only its per-agent caller key; operation allow-lists are the tool boundaries; the README carries the production MCP topology and the real-org switch | High | S |
| Consent-required signalling | **Done** — M19: a provider that knows the user has not consented throws Abstractions' `ConsentRequiredException(authorizeUrl)`; the core answers `401 credprox.consent_required` with the URL as the `authorize_url` problem member (only when it is an absolute http(s) URL without credentials) and the refresh-on-401 path keeps the upstream's own 401. A future refresh-token grant (§8.1) emits the same signal natively | Medium | M |
| Per-agent budgets | Request caps per caller landed in M15 (§3.7: fixed window, optional per-cluster override, `429 credprox.caller_throttled`); **cost caps are on the backlog** (owner, 2026-11-28, future enhancement): a per-caller spend or LLM-token ceiling per day, fed by the M50 usage metering that already counts input and output tokens per route, refusing with a distinct problem type once the ceiling is reached | Medium | M |
| Human-approval gate | **Backlog** (owner, 2026-11-28, future enhancement; the strongest agent fit of the four added that day). Operations matched by the existing per-caller operation rules (e.g. `POST /payroll/*`) are held until a human approves them. Prior art: the OpenID CIBA flow (Client-Initiated Backchannel Authentication), as used by Auth0, WorkOS and Twilio for agent approvals - a human-readable binding message, an expiry, no automatic retry after expiry, and poll, ping or push delivery. Open design points: hold the request or answer with a pending status, where the approval is sent, and how an approval is bound to the exact request | Medium | L |
| MCP-aware authorization | **Backlog** (owner, 2026-11-28, future enhancement). Allow or deny individual MCP tools per caller (tool name, not only method and path), and answer MCP clients with the standard OAuth discovery and `WWW-Authenticate` shapes so they can obtain a CredProx caller token on their own. Prior art: WorkOS per-tool scopes and AuthKit MCP auth | Medium | M |
| Cross-app agent sign-in (ID-JAG) | **Backlog, watch** (owner, 2026-11-28, future enhancement). The emerging OAuth Identity Assertion JWT Authorization Grant ("Cross App Access", pushed by Okta) lets an enterprise identity provider issue an assertion an agent trades for a token at another application. A likely small extension of the RFC 8693 token exchange CredProx already has (M14). Re-check the draft's status before scheduling; not yet verified against the current specification | Low–Med | S–M |

### 8.4 Traffic shaping and resilience

| Feature | Description | Value | Effort | Hook |
|---|---|---|---|---|
| Outbound throttling | **Done (M8, 0.3.0)** — per-cluster rate/concurrency limiter (`System.Threading.RateLimiting`), honours `Retry-After` and 429, queues briefly instead of failing | High | M | Pipeline |
| Resilience adapter **(in 0.3)** | Retry (idempotent only), timeout, circuit breaker via `Microsoft.Extensions.Http.Resilience` | Medium | S | Pipeline |
| Idempotency keys | Inject `Idempotency-Key` on POST so retries are safe where vendors support it — **open, unscheduled** (decided 2026-11-04: not wanted; the 2026-11-04 idempotency brief was withdrawn before design and superseded by M28) | Low–Med | S | Request |
| Kill switch **(M18)** | **Done** — `CredProx:KillSwitch` `Clusters`/`Callers` id lists, enforced at the new `Stage.ApplyKillSwitch` with `503 credprox.vendor_disabled` / `credprox.caller_disabled`; live on config reload, failed rebind keeps the previous switch state, section fail-closed like the rest | Medium | S | Request |

### 8.5 Observability, audit and operations

| Feature | Description | Value | Effort |
|---|---|---|---|
| Audit log with redaction **(in 0.3)** | Caller, vendor, method, path template, status, latency, bytes. Configurable header/JSON-field masking. Sink abstraction (ILogger, OTel logs, file) | High | M |
| Credential health monitoring **(in 0.3)** | Background check that tokens can still be obtained and certs are not near expiry. Health check + metric + log warning N days before expiry | High | S |
| Usage metering / chargeback | **Scheduled as M50** (owner, 2026-11-22), with LLM token counts added | Medium | S |
| Error normalisation **(M24, Done)** | Vendor error bodies → RFC 7807 `ProblemDetails`, with a distinct `type` for proxy vs vendor failures — **Done**: default-on lossless rewrite (`vendor_detail`/`vendor_content_type` embed) after the scrubber, charset gate (absent/UTF-8/US-ASCII normalise, anything else byte-identical rather than re-encoded — quoted parameter values like charset="utf-8" count as anything else, since the gate matches the unquoted name; if that ever matters, strip matched quotes in the gate), cap with byte-identical over-cap pass-through, global and per-route opt-outs | Medium | M |
| Admin introspection endpoint | Routes, features, token status (expiry, last error) — **never** secret values. Behind an admin policy | Medium | S |
| Secret scrubbing of header and trailer names | Open (backlog, 2026-12-01): the scrubber rewrites header and trailer **values** that carry a registered secret, but not **names**. One change for both: compare names case-insensitively (HTTP/2 lower-cases them) against the registered secret values, drop a matching field from the caller response and log that one was dropped, never its name or value. Needs a two-sided cell that plants a secret in a name. No vendor is known to do this; it is documented as known behaviour for the next release | Low–Med | S |
| Key Vault-signed client assertions | Open (owner, 2026-12-01, backlog): today `JwtAssertion` (`private_key_jwt`, `Exchange: ClientAssertion`) loads the private key from the secret store into process memory and signs locally. This feature signs the assertion through Key Vault's sign operation (keys/sign, RS256 or ES256) instead, so the private key never leaves Key Vault or its HSM and the process holds no key material at all. Testable example: an offline cell against a Key Vault sign stand-in, asserting the token endpoint receives a valid assertion and that no key bytes are ever loaded into the process; a live cell signing with a real Key Vault key and exchanging it at an Entra app registration whose certificate credential matches that key | Medium | M |
| Configuration-reload watch for the credential, destination and connection registries | Open (backlog, 2026-12-01): with a host-replaced, non-configuration secret source, these three registries rebind only when the secret source's change token fires, so a configuration edit (for example removing a destination) waits for that token or a restart. The startup disclosure line states this. The kill switch and the caller registry already follow configuration reloads too. Extending the same composite watch needs a reason per registry, since their rebinds also drive secret resolution | Medium | S |

### 8.6 Developer experience

| Feature | Description | Value | Effort |
|---|---|---|---|
| Record/replay mode | Record real vendor responses (redacted) to fixtures, replay in dev/CI | Medium | M |
| Vendor presets → **vendor config snippets (docs), M28** | **Done (M28, 2026-11-05)** — `docs/vendors/` pages (ADP, Workday, Salesforce, ServiceNow, GitHub Apps, + Microsoft Graph and Spotify): one complete `CredProx:` snippet each, bound + validated through the real fail-closed startup path in CI. Packaging snippets as reusable config remains the community-preset route (`CredProx:Presets` / `IPresetSource`), unchanged | High (adoption) | S each |
| `dotnet new credprox` template | Minimal host + sample config | Medium | S |
| Fail-closed unknown-key validation for the remaining sections | **Done** — M14a (`CredProx:Callers`/`CallerAuth`), M16 (`CredProx:Credentials`, allowed keys = the options properties by reflection, preset layering included, plugins covered), M17 (`CredProx:Destinations`/`Connections` startup + reload; `Audit`/`Health`/`Throttling`/`Resilience` startup; the `CredProx` root rejects unknown keys and misspelled section names). Shared `ConfigKeyValidator`; every `CredProx:` key is now validated somewhere | Medium | S |
| Aspire integration | `AddCredProx()` resource for .NET Aspire AppHost | Low–Med | S |
| Graph admin-consent live variants | E5 real-tenant runs scoped to `graph.microsoft.com` (app-permission variants needing admin consent). Parked out of M26 (2026-10-30): the milestone is strictly the consent-free set — Azure RBAC targets need no tenant consent policy cooperation; revisit if self-consent is possible | Low | S |
| Baseline rotation to published `0.8.0` bytes | **Done** at 0.8.1 (2026-11-04, full-scrub decision): `PackageValidationBaselineVersion` → `0.8.0`, `build/baselines/` replaced with the four registry-served `0.8.0` nupkgs (ADR-0001; the `0.7.1` generation subsumed, reasons in ADR-0001). Dropped the legacy internal URL from the current tree (was the `0.7.0` nuspecs' `RepositoryUrl`) | Medium | S |
| Baseline rotation to published `0.9.0` bytes | **Done** at 0.9.1 prep (2026-11-09): `PackageValidationBaselineVersion` → `0.9.0`, `build/baselines/` replaced with the four registry-served `0.9.0` nupkgs (sha256-verified; ADR-0001) | Medium | S |
| Baseline rotation to published `0.9.1` bytes | **Done** at 0.9.2 prep (2026-11-10): `PackageValidationBaselineVersion` → `0.9.1`, `build/baselines/` replaced with the four registry-served `0.9.1` nupkgs (sha256-verified against the PUBLISHING.md release-history list; ADR-0001 note added) | Medium | S |
| Baseline rotation to published `0.9.2` bytes | **Done** at 0.9.3 prep (2026-11-11): `PackageValidationBaselineVersion` → `0.9.2`, `build/baselines/` replaced with the four registry-served `0.9.2` nupkgs (sha256-verified against the PUBLISHING.md release-history list; ADR-0001 note added) | Medium | S |
| Baseline rotation to published `0.9.3` bytes | **Done** at the 0.9.4 prep (2026-11-15): `PackageValidationBaselineVersion` → `0.9.3`, `build/baselines/` replaced with the four registry-served `0.9.3` nupkgs (sha256-verified against the PUBLISHING.md release-history list; ADR-0001 note added) | Medium | S |
| Baseline rotation to published `0.9.4` bytes | **Done** at the 0.10.0 prep (2026-11-15): `PackageValidationBaselineVersion` → `0.9.4`, `build/baselines/` replaced with the four registry-served `0.9.4` nupkgs (sha256-verified against the PUBLISHING.md release-history list; ADR-0001 note added) | Medium | S |
| Baseline rotation to published `0.10.0` bytes | **Done** at the 0.11.0 prep (2026-11-16): `PackageValidationBaselineVersion` → `0.10.0`, `build/baselines/` replaced with the four registry-served `0.10.0` nupkgs (sha256-verified against the PUBLISHING.md release-history list; ADR-0001 note added) | Medium | S |
| Baseline rotation each release | **Done through 0.13.0** — the rotation to the published `0.11.0` bytes ran with the 0.12.0 prep, and the rotation to the ten published `0.12.0` bytes with the 0.13.0 prep (package validation on all ten packages). The next one, to `0.13.0`, runs at the next release prep (ADR-0001) |
| Post-M42 hygiene | **Done 2026-11-17** (main 932f7e8, with the vendor-pause throttle fix) — one unit after M42: plan-section and milestone ids out of the `///` comments in `src/` (about 348 lines, 148 files; ADR references stay) and out of public docs and CI step names (the E-numbers); the `ThrottleClusterOptions` wording at `CallerDefinition.cs`/`CallerBudgetFeature.cs`; sample fixtures reclaim their own leftover stack before asserting free ports (11 fixtures); compose project names scoped per checkout (`-p`); the loaded-library stamp lines visible in `samples/port-uniqueness.sh`. Also on the next owner-run live gate: `scripts/live-azure-smoke.sh` changed in M42 (environment-style start) and is unverified live |
| Doc output-block drift | **Done 2026-11-18** (M43 slice B) — sample README output blocks must match literals in the sources (`SamplesReadmeOutputGuardTests`); it binds per block and literals only, a documented limit |
| Stamp gate: a bin without libraries | **Done 2026-11-18** (M43 slice B) — `LoadedLibraryStampTests` fails when an expected sample bin holds no CredProx library |
| Attach-arm allocation drift | **Done 2026-11-18** (M43 slice A) — the cause was a per-request closure on the request state; it is now a flag, the three arms are back at their 0.11.0 bytes, and `CredProxRequestStateShapeTests` guards the state while the bench gate guards the numbers |
| CI job time limits: resize from a real run | Open — the examples job's 30 min is provisional (619 s green at the 0.12.0 shape plus about 300 s for the two steps added since); `fuzz-run`'s 15 min has no public measurement of its fuzz-image build. Resize both from the first green public run of the current shape |
| Nightly fuzz script: self-repair of a docker-created findings parent | Open, low (local re-runs only; CI is unaffected) — today the script stops with the wipe command; it could instead repair the parent in place. The `$FINDINGS`-level chmod is now redundant with the parent chmod, harmless |
| 0.12.0 post-publish | **Done 2026-11-18** — the benchmark baseline holds the 0.12.0 bytes (`tests/CredProx.Benchmarks/baselines/0.12.0/`), and the AgentEgress audit-line race is fixed |
| Benchmark docs: results path | **Done 2026-11-18** (M43 slice B) — the compare example names the path the documented run command writes |
| `expires_in` parsing hygiene | **Done** at M37 (2026-11-14, commit `e998534`): a numeric-string `expires_in` of `Infinity`/`-Infinity`/`NaN` (and a thousands-grouped one like `"1,000"`) now rejects through the M33 protocol-violation path — nothing cached, message names field + credential id only; string parsing is `NumberStyles.Float` + `CultureInfo.InvariantCulture`, so the cached lifetime never depends on the machine's culture (grouped-digit rejection rationale in the CHANGELOG). Tests RED 4/4 at `f34b86e` first. | Low | S |
| Token lifetime policy across providers | **Done** at M38 (2026-11-15, commits `d7cb48f`/`7e7248f`/`62ebecd`/`cea10bd`; owner ruling "your call" through the M38 row): one policy for all three providers that read `expires_in` from a vendor body. (A) `TokenExchangeProvider` and `JwtAssertionProvider` now reject non-finite (`"Infinity"`/`"-Infinity"`/`"NaN"`) and thousands-grouped `expires_in` through the M33 protocol-violation path — same rule as the OAuth provider (M37 A1). (B) A non-empty non-numeric string (`"abc"`, `"0x10"`, `"soon"`) rejects on all three providers; `""` is ABSENT — it falls back with one warning per credential. (C) Upper sanity cap: every accepted vendor lifetime above 24 h clamps to 24 h with one warning per credential, applied BEFORE `TimeSpan.FromSeconds` so the `1e12`/`1e300` overflow class disappears entirely; the JWT cap applies AFTER the `expires_at` precedence resolution (absolute expiries included); `DefaultLifetime` itself is never capped. (D) `JwtAssertionProvider`'s `expires_at` reads invariantly (`DateTimeStyles.AssumeUniversal | RoundtripKind`): offset-less text is UTC, never host-local; a JSON number is epoch seconds (range-guarded); a present-but-unparseable value falls back to the default with one warning per credential; absent or JSON null stays silent. No new public surface; APICompat stays green against the `0.9.3` baselines. RED battery `e8a4435` at `3b2d758` first. Measured evidence in the M37 hardening reviews at `4e87307` and `1a4ec0e` | Low–Med | S |
| `bench-compare` hardening | **Done** at M37 (2026-11-14, commits `34b9373`/`f912f8b`/`20c4f2c`/`f615112`): all eight M34-review items landed — (1) the SSE stub echoes the credential headers into events so the arms pay for real per-event redaction; (2) `TimeToFirstEvent` asserts the first read starts with `data:` and the stream is bounded at three events; (3) `Statistics.N` below `N_FLOOR` (10) warns, N and P95 print on every `ok` line; (4) P95 is consumed (rendered); (5) `Parameters` is in the comparison key and a duplicate row FAILs unconditionally; (6) `RATIO-SKIPPED` counts as FAIL in fail-mode suites, WARN in warn-mode ones; (7) `ALLOW_PARTIAL=1` with zero methods compared FAILs; (8) `RATIO_WARN` ≥ `RATIO_FAIL` refuses to start (exit 2). Each of (3)–(8) proven by synthetic RED/GREEN probes on copies (9/9 GREEN suite). Overhead baseline re-captured for the changed workload; SSE alloc allowance re-ruled to 12% on a six-pass measured band — max upward excursion +1,520 B (10.5%) over the reference, largest missable SseCredProx regression +1,736 B (+1,737 B smallest caught) (`docs/benchmarks.md`, `baselines/0.9.3/MACHINE.md`) | Low–Med | S |
| Bench gate per-arm allocation allowance | **Done** at 0.9.3 (2026-11-11, owner ruling "fix it" — no release exemption): `bench-compare` gives `TokenCacheBenchmarks.SingleFlight` max(32 B, 1% of baseline) — 64 concurrent waiters, measured band 23,444–23,520 B at unchanged `src/` — keyed by exact `(suite, method)` pair; SSE arms keep 8%; the flat 32 B stays the default for every other arm; the applied allowance prints on every gated arm (`docs/benchmarks.md`). History: the allowance was silently dead between `34b9373` and `0c0318b` — the gate key change orphaned the allowance dict and every arm ran flat 32 B until the re-key — and that interval was never in a released build (0.9.3 = `d3896d0`) | Medium | S |
| `CredProx.Testing` on xunit v3 | Open (owner, 2026-11-28, backlog): move `CredProx.Testing` from the xunit 2 lineage to xunit v3, which drops `xunit.abstractions` and its legacy `licenseUrl` form (accepted and documented for 0.16.0, `docs/release/owner-decisions.md` entry 1). Two independent read-only walks of the xunit.v3 4.0.3 closure found 110 packages and none declaring `xunit.abstractions` at the declared version floors. Breaking for every consumer still on xunit 2, so it lands in a minor with a CHANGELOG entry and an `upgrading.md` section | Medium | M |
| Author code-signing | Open (owner, 2026-11-28, backlog): 0.16.0 ships with nuget.org repository signing only (`docs/release/owner-decisions.md` entry 3). Author signing needs an owner-bought CA-issued code-signing certificate or a managed signing service, a key-custody story, and an RFC 3161 timestamp service; sign after pack, APICompat and SBOM, before any published hash (`docs/release/signing-and-provenance.md`). Revisit at 1.0 | Medium | M |
| Scrubbing pool stress-test liveness | **Done** at M37 (2026-11-14, commit `6fe5b79`): the R1 stress counts disposes fired with a read in flight and asserts at least one per test — measured band over three runs plus the review's independent single run: ByteStream 434–448 of 600 possible, SseStream 66–73 of 360. Sabotage-proved: forcing the aim never to land fails both tests on the liveness assert alone (negatives stay green — the exact silent-pass class this closes). The three fail-closed checks inside `CopyOutput` stay accepted as guards, now stated in the test comment | Low | S |

### 8.7 Inbound-direction twin (optional)

| Feature | Description | Value | Effort |
|---|---|---|---|
| Webhook signature verification | Verify vendor webhooks (Stripe, GitHub, Shopify HMAC, etc.) on inbound routes before forwarding to internal services. Reuses the signing primitives from 8.1 | Medium | M |

### Suggested roadmap

Shipped releases drifted from the original theme buckets (each release took what was
approved next), so the table records what actually shipped plus the forward
plan; §7 milestone rows stay the detailed record.

| Version | Theme | Contents |
|---|---|---|
| **0.3** (first public release) | Credential core, least privilege, operations, traffic, plugins | §4 scope (phases A–C), §5 tests, §6 examples E1–E11 |
| 0.4 | Presets removal | Built-in presets removed (breaking): every vendor an isolated explicit-config sample (M12); E13 AiGateway |
| 0.5 | Delegated | `TokenExchange` (M14/M14a), per-caller budgets (M15), `CredProx:Credentials` unknown-key fail-closed (M16); E14 TokenExchange |
| 0.6 | Least-privilege & agent batch | Remaining sections unknown-key fail-closed (M17), kill switch (M18), consent-required signalling (M19), response secret scrubbing incl. SSE event framing (M20/M22); E15 AgentEgress (M21) |
| 0.7 | Vendor shapes | Session-cookie login with a generic successor to the original Cayuse demo (selected 2026-10-20; M23, E16 SessionCookie), vendor error normalisation with lossless `vendor_detail` embed and per-route opt-out (M24, §8.5) |
| 0.8 | Public line | Entra on-behalf-of removal (M27, breaking — CHANGELOG is the contract), GitHub clean-start pivot (M25), live Azure validation M26 + round 2 M29 (evidence `docs/live-validation-report.md`), vendor config snippets (M28); 0.8.0–0.8.2 |
| 0.9–0.23 | Hardening and operations | Shipped milestone by milestone; §7 rows M30–M68 are the record (deep security audits, metering, Windows, WebSockets, the analysis toolchain) |
| 0.24 | AI | `CredProx.AI` (M69): per-caller model allow-list, credential key pools, token-usage metering |
| 0.25 | AWS and scale-out | `CredProx.Aws` SigV4 (M70); shared state and `CredProx.Redis` (M71) |
| later | Breadth (owner, 2027-01-01: scheduled for the future) | More secret stores (HashiCorp Vault, AWS Secrets Manager, Google Secret Manager); inbound webhook signature verification (Stripe, GitHub, Slack; §8.7); in `CredProx.AI`: outbound prompt redaction and a per-caller prompt and response audit log, then token budgets after M71; idempotency keys; refresh-token grant; placeholder substitution; admin endpoint |
| 1.0 | Stable API | `[Experimental]` removed from plugin contract, package validation baseline locked, docs site, external security review |

---

## 9. Risks and open decisions

- **Security posture.** A credential broker is a high-value target. The library must make the safe
  path the default: allow-lists, header stripping, no secret logging, and validation at startup.
  Do a security self-review before the first release, an external review before 1.0, and publish `SECURITY.md` from the first preview.
- **Body buffering.** HMAC and SigV4 need the body; this conflicts with YARP streaming. Make
  buffering opt-in per route with a size cap.
- **Distributed token cache.** In-memory is fine per instance. Scale-out users may want a shared
  cache. Keep `ITokenCache` an interface and do not build a shared one yet.
- **Larger first release.** Going straight to the 0.3 scope delays outside feedback by about five
  weeks. Mitigation: the three phase previews on the machine-local registry, used by the HR integrations
  (E6) from preview 1 onward.
- **Plugin contract churn.** Opening the plugin API in the first release invites dependents before
  the contract is proven. Mitigation: `[Experimental]` until 1.0, and dogfooding every built-in.
- **CI capacity.** Container E2E and load tests need Docker on the runner (GitHub's
  ubuntu runners have it); nightly vendor smoke tests need vendor secrets stored as
  repository secrets.
- **Open decisions — all settled 2026-10-15 (M11 kickoff):**
  1. Credential failure status: **`502`**, as §3.4 already says. No code change.
  2. Public source host: the internal repository, with a GitHub push planned later.
     **Amended 2026-10-29 (M25): the source home is GitHub
     (`https://github.com/GravLabs/cred-prox`)** — package metadata, SourceLink and live
     links point there; the launch is a squashed clean-start snapshot (no full history);
     the internal repository stays the `origin` remote and the registry host.
  3. nuget.org: **postponed** (superseded 2026-11-19: the owner put 0.13.x on nuget.org ahead of 1.0; M44). `0.3.0` publishes to the machine-local NuGet registry only
     (see PUBLISHING.md).
     **Unchanged by M25:** the registry scope stays as-is (machine-local feed per
     PUBLISHING.md); nuget.org remains postponed.
  4. Version: **`0.3.0`**.
  5. The GitHub `yarp-proxy-custom-extensions` repo: scheduled for **decommissioning**;
     not part of M11.

---

*Sources for the landscape section:* Duende BFF YARP docs (docs.duendesoftware.com/bff/fundamentals/apis/yarp),
Linbik.YARP (nuget.org/packages/Linbik.YARP), MuleSoft outbound OAuth / OBO credential injection policies
(docs.mulesoft.com/gateway), agentgateway credential brokering blog (agentgateway.dev, 2026-07-27),
Gravitee MCP credential brokering, Permit.io egress proxy credentials. YARP API surface verified against
`Yarp.ReverseProxy` 2.3.0 XML docs.

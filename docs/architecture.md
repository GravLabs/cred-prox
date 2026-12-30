# Architecture and how it works

CredProx sits between your callers and your vendor APIs. A request arrives, CredProx
authenticates the caller, decides what the caller may do, attaches the right outbound
credential, forwards the call, and shapes the response before it goes back. This page
walks the request path, the token cache, and how configuration changes reach a running
proxy.

## The request path, stage by stage

Every stage is a feature in the proxy pipeline, and the core runs the stages in a fixed
order whatever order the features were registered in. A stage that refuses ends the
request with a problem document (see the [error catalogue](reference/errors.md)); every
other stage passes the request on.

```mermaid
flowchart TD
    A[Request arrives] --> C[Caller authentication]
    C --> K[Kill switch]
    K --> O[Operation allow-list]
    O --> D[Destination resolution]
    D --> B[Caller budgets]
    B --> H[Header hygiene]
    H --> CA[Credential attach]
    CA --> SG[HMAC signing]
    SG --> T[Throttling and resilience]
    T --> U[Send to the upstream vendor]
    U --> S[Response scrub]
    S --> E[Error normalisation]
    E --> R[Response to caller]
```

1. **Caller authentication.** The caller's API key is checked against the caller
   registry (or, when caller tokens are configured, its bearer token is validated). A
   missing or bad key is refused with `credprox.caller_unauthenticated`.
2. **Kill switch.** A caller or a destination cluster listed under
   `CredProx:KillSwitch` is out of service: the request is refused with
   `credprox.caller_disabled` or `credprox.vendor_disabled` before any partition,
   token endpoint or upstream is touched. It runs after authentication, so a disabled
   caller still has to present a valid key; the switch is never an anonymous bypass.
3. **Operation allow-list.** The caller may only use the operations its entry allows.
   Anything else is refused with `credprox.operation_not_allowed`.
4. **Destination resolution.** The request is mapped to the destination it targets, and
   the destination's partition (checked against its allow-list) and connection settings
   are resolved.
5. **Caller budgets.** Per-caller rate and concurrency limits for the resolved
   destination are enforced. Exhausting a budget is refused with
   `credprox.caller_throttled`, before any token endpoint or upstream is called.
6. **Header hygiene.** Headers CredProx owns or must not trust, including the inbound
   caller key, are removed from the outbound request, so a caller cannot smuggle a header
   the proxy or the vendor would read as authoritative.
7. **Credential attach.** The outbound credential for the route is obtained and attached
   to the request, replacing any credential the caller sent. If the route requires an
   inbound token, it is validated here. Failures are `credprox.inbound_token_missing`,
   `credprox.inbound_token_invalid`, `credprox.consent_required` or
   `credprox.credential_unavailable`.
8. **Signing.** For an HMAC credential, the signature is computed over the final request
   and written to its header. It runs after every other change to the request, because a
   signature over an earlier form would be invalid. Failures are
   `credprox.canonical_ambiguous` and `credprox.body_too_large_to_sign`.
9. **Throttling and resilience.** The outbound call passes the destination's throttle
   queue and the resilience pipeline: retries with backoff and a per-upstream circuit
   breaker. A full queue or exceeded wait is `credprox.throttled`; an open circuit is
   `credprox.upstream_unavailable`; an exceeded attempt timeout is
   `credprox.upstream_timeout`.
10. **Send.** The request goes to the vendor. On metered routes, the request body bytes
    actually sent are counted here.
11. **Response shaping.** Before the caller sees any of the response, the scrubber
    removes the injected credential from responses that reflect it back (a response that
    cannot be inspected is withheld with `credprox.response_uninspectable`), then error
    normalisation rewrites a vendor 4xx or 5xx into the CredProx problem shape, keeping
    the vendor's status and preserving its payload in `vendor_detail` under
    `credprox.vendor_error`. On metered routes, response bytes are counted and, on opted-in
    routes, the provider's own usage report is read; metering never changes what the
    caller receives.

## The token cache

Outbound tokens are expensive to fetch, so CredProx caches them per credential,
partition and options fingerprint. The
cache is single-flight: concurrent requests for the same token wait on one fetch instead
of stampeding the vendor. A failed fetch is negatively cached for a short time so a
down vendor is not retried on every request. Each cached entry carries a fingerprint of
the bound options that produced it, so a configuration change invalidates exactly the
entries whose options changed and leaves the rest alive. Tokens are refreshed early,
before expiry, and never served after the vendor would consider them dead.

## Live reload and the completeness hold

Configuration is watched. When it changes, five registries rebuild from the new values
without a restart: callers, credentials (with the presets they use), destinations,
connections and the kill switch. A rebuild that fails validation is logged without
secret values, and the previous registry keeps serving, so a bad edit never takes the
proxy down. Other sections are read once at startup; the
[Production checklist](production.md#9-live-reload-and-the-completeness-hold) lists them.

A reload can also arrive while the configuration is incomplete. When a watched
configuration file fails to load (a half-written or malformed file), .NET clears that
file's data, and the next reload of any other provider would rebind from the partial
configuration and silently drop everything the broken file carried. The **completeness
hold** prevents this:

- It is based on file providers. While any watched (reload-on-change) file provider has
  failed to load, or a required (non-optional) reload-on-change file is missing, every
  registry rebind and the secret snapshot freeze at their last good state, and the YARP
  route table is held too, so routes are not dropped.
- Setting `Ignore = true` in the host's `OnLoadException` handler does not bypass it: the
  provider still cleared the file's data, so the hold stays up.
- It releases when that provider loads cleanly again. Rebinds resume and the route table
  picks up the repaired file, including any route edits made in the fix.
- Non-file providers (environment variables, Key Vault and so on) are out of scope; their
  failure modes keep their previous data.

A failed load is logged as an error, the hold as a warning, and the release as an
information line.

## Design decisions

The decisions behind this shape are recorded as architecture decision records:

- [ADR 0001 — baseline validation from committed packages](adr/0001-baseline-validation-from-committed-packages.md)
- [ADR 0002 — remove Entra OBO](adr/0002-remove-entra-obo.md)
- [ADR 0003 — token exchange requires HTTPS metadata](adr/0003-token-exchange-require-https-metadata.md)
- [ADR 0004 — short-lived scoped caller tokens](adr/0004-short-lived-scoped-caller-tokens.md)
- [ADR 0005 — minimal core feature packages](adr/0005-minimal-core-feature-packages.md)
- [ADR 0006 — replace or turn off a built-in](adr/0006-replace-or-turn-off-a-built-in.md)
- [ADR 0007 — six packages, one entry point](adr/0007-six-packages-one-entry-point.md)
- [ADR 0008 — usage metering plugin placement](adr/0008-usage-metering-plugin-placement.md)
- [ADR 0009 — usage format per route and local models](adr/0009-usage-format-per-route-and-local-models.md)
- [ADR 0010 — the completeness hold](adr/0010-completeness-hold.md)
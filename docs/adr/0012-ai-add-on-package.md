# ADR-0012: AI-specific behaviour lives in an add-on package, `CredProx.AI`
Date: 2027-01-01. Status: accepted (owner, 2027-01-01).
Milestone: M69.

## Context
Proxies that front AI providers want controls a general credential proxy doesn't need:
- which models each caller may use;
- several API keys for one vendor, rotated when one is rate-limited;
- token-usage counts read from the provider's own usage report.

The owner asked whether such features could be plugins rather than new core features. They can.
The core already exposes the extension points they need: request, pipeline and response features,
credential providers, the usage-reader interface, the caller identity and the request state with
its bounded body measurement and its refusal helper.

A survey of the packages found that the core `CredProx` package holds no AI-specific code. The
only AI-specific code in any package was the OpenAI and Anthropic token-usage readers in
`CredProx.Operations`.

## Decision
A seventh package, `CredProx.AI`, holds every AI-specific feature:
- the per-caller model allow-list;
- credential key pools;
- the token-usage readers, moved from `CredProx.Operations` along with their per-route
  usage-format setting.

It uses only public extension points and configures under its own top-level `CredProxAI` section
(environment variables `CredProxAI__…`), never under `CredProx:`. `CredProx.Operations`
keeps generic metering (requests and bytes); the metric names stay the same.

The core gains no AI feature. If a `CredProx.AI` feature turns out to need a core change, that change
must be generic (useful to any plugin), and the owner decides it.

Later AI features go to the same package (owner, 2027-01-01): outbound prompt redaction, a per-caller
prompt and response audit log, and token budgets once shared state exists.

## Consequences
- Hosts that don't front AI providers carry none of it. The core stays a credential proxy.
- Moving the usage readers is a breaking configuration change for anyone who turned on token
  counting. The upgrading guide for 0.24 gives the before and after. Accepted while the library has
  no users (owner, 2027-01-01).
- The public extension points become load-bearing for a first-party package, which is a good test of
  the plugin contract before it is frozen at 1.0.
- The model allow-list reads request bodies, so it inherits the body-inspection rules learnt
  elsewhere:
  - it reads under the aggregate body bound;
  - it replays the body unchanged;
  - it refuses what it cannot inspect (compressed, oversized, unparseable or ambiguous bodies)
    rather than passing it.

# CredProx.AI

The AI add-on for [CredProx](https://github.com/GravLabs/cred-prox), the outbound
credential broker for .NET built on YARP. Install it when the proxy talks to LLM APIs and
you want their token usage metered, and — from 0.24.0 onward — per-caller model
allow-lists and credential key pools on top.

## Install

```bash
dotnet add package CredProx.AI
```

Then add `.AddAi()` to the builder chain after `.AddOperations()`:

```csharp
builder.AddCredProx(configuration).AddOperations().AddAi();
```

## What it does

- **Token-usage metering.** The OpenAI and Anthropic usage readers (JSON and SSE) and
  their walker live here, behind the public `IUsageReader`; the generic metering leg
  (requests, bytes) stays in `CredProx.Operations` and its metric names and tags are
  unchanged. A route opts in through the `CredProx.AI.Usage` route metadata, whose value
  names the usage format (`openai`, `anthropic`, or a host reader's own).
- **Per-caller model allow-list.** A route opts in through the `CredProx.AI.Models`
  route metadata; the model the caller asks for — the JSON body's `model`, or the
  deployment segment of an Azure OpenAI path — must be on the caller's list under
  `CredProxAI:Models:Callers:{callerId}` (exact, case-sensitive names; a trailing `*`
  allows a prefix), or the request answers `403 credprox.model_not_allowed` before the
  credential is attached. A caller with no list is refused while
  `CredProxAI:Models:UnlistedCallers` refuses (the default); an oversized, unparseable,
  non-JSON or compressed body, a duplicated `model` key and a request naming no model
  are refused too. The body is read under the aggregate bound and replayed unchanged.
  Set `CredProx:RouteMetadata:UnknownKeys` to `Refuse` in production so a route that
  opts into enforcement on a host without this package fails startup instead of
  forwarding unchecked.
- **Credential key pools.** A `KeyPool` credential type holds several API keys for one
  vendor under one header name and rotates them round robin over the healthy keys. A key
  the vendor answers `429` for cools down for the response's `Retry-After` (delta-seconds
  or HTTP-date) or the pool's `CooldownSeconds` default; later requests skip cooled keys,
  and when every key is cooling the caller answers `429 credprox.key_pool_cooled` with
  the shortest remaining `Retry-After` and no vendor call. Keys are named by their
  position in the pool — never by value — in logs, metrics and audit. Cooldowns survive a
  configuration reload for the positions whose secret reference did not change, and reset
  for a position whose reference did. Static keys only.

## Notes

- The package ships without an API baseline until its first published release;
  ApiCompat validation is off for it in the meantime.
- The pre-0.24 usage-route key is removed: a route still carrying it fails the
  configuration load at startup and on every reload, naming the new key and this
  package as its provider (docs/upgrading.md carries the before/after).
# Extending CredProx

This page explains how to add your own credential types, caller authenticators, secret
sources, pipeline features and presets, how to shape requests and responses, and how to
replace or turn off a built-in.

Everything the built-ins use is public. A third-party package is written the same way
the built-in packages are:

1. Implement a contract from `CredProx.Abstractions` (the caller-registry contributor
   contract lives in the core).
2. Add one extension method on the `CredProxBuilder` that the `AddCredProx` entry
   returns, as `.AddIdentity()` and `.AddOperations()` do.
3. Prove the behaviour with the conformance suites in `CredProx.Testing`.

The smallest complete example is [`samples/CustomPlugin`](../samples/CustomPlugin): a
credential type in about 50 lines, with its conformance tests.

## The seams

| Seam | Contract | You register with |
|---|---|---|
| Caller authenticator | `ICallerAuthenticator` | `WithCallerAuthenticator<T>()` on the builder — registering one brings the caller policy pipeline with it |
| Registry validator | `ICallerRegistryValidator` | `WithCallerRegistryValidator<T>()` — a fail-closed startup check over the built caller registry |
| Registry contributor | `ICallerRegistryContributor` | `WithCallerRegistryContributor<T>()`; the core builds the registry from all contributors, generation-tracked |
| Credential type | `ICredentialProvider<TOptions>` | `WithCredentialType<TProvider, TOptions>(typeName)` |
| Secret source | `ISecretSource` (+ `ISecretAccessor` for resolution) | register the source; `secret:` references then resolve through it, unresolvable names refuse startup |
| Pipeline feature | `IPipelineFeature` (plus the request / connection / response flavours) | register the feature; stages run in a fixed order, and `AbortAsync` short-circuits the pipeline |
| Body hand-off | `CredProxRequestState` | read-only: features that need the whole outbound body buffer through this measured seam, with a byte cap |

### Registering a credential type

`AddCredProxCredentialType<TProvider, TOptions>(typeName)` is public (experimental): it
maps a configuration `Type` name to the provider and its options type, one registration
per name — whoever registers first wins. A credential section naming an unregistered type
fails startup; there is no discovery and no default fallback.

### Refusing a request from a credential provider

A provider can refuse a request without a vendor call by throwing
`CredentialRefusalException(statusCode, problemCode, title, retryAfter)`: the core
answers with exactly that status, `credprox.*` problem code and optional
`Retry-After`, and forwards nothing. What the plugin sends is validated, never
trusted — the status must be 4xx or 5xx and the code must be a `credprox.*` code of
the shipped shape; anything else falls back to `502 credprox.credential_unavailable`,
so a plugin cannot forge an arbitrary response.

## Replacing or turning off a built-in

The contract is in [ADR-0006](adr/0006-replace-or-turn-off-a-built-in.md): a single
service is replaced **host-first** — register your implementation before the
`AddCredProx` entry call and yours is the one used; a pipeline stage is **extend-only** —
you add a stage beside the built-ins, you do not replace or remove one, because the
stages are what lets CredProx promise a credential never reaches the upstream and a
secret never reaches the caller; and an optional stage is turned off **only by its
named switch**.

The single services, and how to replace each:

| Built-in | What it does | Replace how | Turn off |
|---|---|---|---|
| `ITokenCache` (in-memory) | Caches vendor tokens, one flight per key, early refresh | Register your `ITokenCache` before `AddCredProx` | No switch — the credential path needs a cache; replace it rather than remove it |
| `ISecretSource` (configuration-backed) | Resolves `secret:` references from `CredProx:Secrets` and reloads on config change | Register your `ISecretSource` before `AddCredProx` (your source signals changes to its secret values; configuration edits rebind the registries through the configuration reload token either way) | No switch — it is the core's secret plumbing |
| `TimeProvider.System` | The clock everything time-based reads | Register your `TimeProvider` before `AddCredProx` (a test clock just works) | No switch |
| `ICallerStore` (caller keys) | Maps a presented caller key to its caller | Register your `ICallerStore` before `AddCredProx` | The caller-key feature is opt-in: without a key hash under `CredProx:Callers` there is nothing to turn off |
| `ICallerTokenMapper` | Turns an authenticated caller token into a caller | Register your mapper before `.AddIdentity()` | No switch — a caller token that maps to nobody is refused |
| The caller-token validation handler | Validates the caller token (issuer, audience, expiry) | Pass `registerScheme` to `.AddIdentity(registerScheme: …)` — your handler owns the scheme; the `MaxTokenAge` bound still applies | The caller-token feature is opt-in |
| The forwarder client factory | Builds the outbound `HttpClient` | Subclass `CredProxForwarderHttpClientFactory` and `Replace` it after the CredProx calls | No switch — outbound always goes through it |
| `IAuditSink` registrations | Where audit records go | Add your sinks; the recorder itself is not replaceable (that is deliberate) | `CredProx:Audit:Enabled=false` |

The pipeline stages — header hygiene, credential attach, operation allow-list,
scrubbing, error normalisation, the kill switch, refresh-on-401, the startup guards —
are **extend-only**: register your feature and it runs alongside them; removing a
built-in stage's registration is unsupported. Only these have an off switch:

| Switch | What it stops |
|---|---|
| `CredProx:Scrubbing:Enabled=false` | Response scrubbing |
| `CredProx:Errors:Enabled=false`; route metadata `CredProx.ErrorNormalisation="off"` | Error normalisation, globally or per route |
| `CredProx:Audit:Enabled=false` | Audit records |
| `CredProx:Health:Enabled=false` | Health monitoring entirely — neither the probe loop nor the `credprox` health check is registered |
| Route metadata `"CredProx.Caller": "anonymous"` | Caller authentication for that one route |

Everything else fail-closes and has no off switch by design: header hygiene strips,
credential attach, the operation allow-list, the kill switch, refresh-on-401, the
startup validators and the unknown-key refusal. If you genuinely need to replace a
stage, open an issue — the answer is an ADR discussion, not a hidden flag.

Four interactions worth knowing before you flip a switch:

- **Scrubbing off while error normalisation stays on:** the normaliser runs after the
  scrubber, so an error body's `vendor_detail` can embed vendor bytes that scrubbing
  would have removed. Turn both off, or keep scrubbing on.
- **A pre-registered `CallerKeyOptions`:** the caller-key extension adds its
  config-bound instance with `TryAdd`, so a plain instance you registered earlier
  wins **for the header hygiene that reads that singleton** — but the caller-key
  authentication scheme always takes `HeaderName` from the config-bound instance,
  and the `CredProx:CallerAuth` section is always read: its unknown keys still
  refuse startup. A pre-registered instance with a different `HeaderName` makes
  hygiene and authentication name different headers; set the header in config
  instead.
- **A pre-registered `CredProxHealthOptions`:** health is the one named switch decided at
  registration time — `CredProx:Health:Enabled` in configuration decides whether the probe
  loop and the `credprox` check are registered, and an instance you registered earlier does
  not change that decision. It still governs the probe interval and the expiry-warning
  window used by the probes that are registered. The scrubbing, error-normalisation and
  audit switches are read from the registered instance at run time, so there an instance
  you registered earlier does flip the feature.
- **A pre-registered `CallerTokenOptions`:** the caller-token extension is the deliberate
  exception to the `TryAdd` rule — it adds its config-bound options with `AddSingleton`,
  so the last registration wins and the fail-closed `MaxTokenAge` bound always comes from
  configuration; an instance you registered earlier is superseded
  ([ADR-0004](adr/0004-short-lived-scoped-caller-tokens.md)).

## Shaping requests and responses

CredProx forwards request bodies unchanged and changes responses only by scrubbing and
error normalisation. To shape payloads, follow pagination or batch calls, you write a
feature against one of three contracts in `CredProx.Abstractions`. All three are marked
`[Experimental("CREDPROX001")]`: they may change before 1.0, so suppress `CREDPROX001`
knowingly and pin the CredProx version you tested.

### The three feature kinds

| Contract | Runs | Sees | Use it to |
|---|---|---|---|
| `IRequestFeature` | once per caller request, in YARP's request transform, in `Stage` order, before any outbound handler | the inbound `HttpContext`; the outbound request is `CredProxRequestState.ProxyRequest` | add or rewrite headers, path, query or body; refuse with `state.AbortAsync` |
| `IPipelineFeature` | as a `DelegatingHandler` around the outbound call, one handler chain per cluster | each `HttpRequestMessage` sent and each `HttpResponseMessage` returned | make several upstream calls for one caller request (pagination, batching), or wrap the call (throttling, retries) |
| `IResponseFeature` | once per upstream response, after refresh-on-401 has settled and before the caller gets a byte, in `Stage` order | `CredProxRequestState.ProxyResponse`, headers and body | inspect, rewrite or replace the response |

The stage order is in [Architecture: the request path, stage by
stage](architecture.md#the-request-path-stage-by-stage). Features that share a stage keep
their registration order, so a feature registered after `AddCredProx` runs after the
built-ins of its stage. Every feature is a plain registration:

```csharp
builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestFeature, ApiVersionHeaderFeature>());
builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IResponseFeature, RenameFieldFeature>());
builder.Services.TryAddEnumerable(ServiceDescriptor.Singleton<IPipelineFeature, PaginationFeature>());
```

The outbound handler chain, from the caller's side to the vendor's:

1. The `IPipelineFeature` handlers, lowest `Stage` outermost; within a stage, higher
   `Order` outermost. The built-in throttle is order 10 and resilience order 0.
2. The response dispatcher, which runs the `IResponseFeature`s (the scrubber, error
   normalisation, metering and yours) on the response the inner handlers return.
3. Refresh-on-401.
4. The connection to the vendor.

So a pipeline feature that makes several upstream calls gets every response already
scrubbed and normalised, and refresh-on-401 works on each call, provided each call
carries the original request's message options (see the pagination sample).

**Who owns the response body.** The content on `ProxyResponse` is what the proxy copies
to the caller. A response feature that reads it has consumed it, so it must put a
complete body back and dispose the content it replaced. A feature that wraps the stream
takes ownership of the original and disposes it with the wrapper. A response feature that
throws fails the response: the caller gets an error, never the raw vendor bytes.

### An IRequestFeature: a vendor-required header from route metadata

From [`samples/Pagination/ApiVersionHeaderFeature.cs`](../samples/Pagination/ApiVersionHeaderFeature.cs).
A route that carries `"Vendor.ApiVersion": "2024-10-01"` in its metadata gets an
`X-Api-Version` header on the outbound request; other routes are left alone. It runs at
`Stage.ShapeHeaders`, before the credential is attached.

```csharp
public ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
{
    ArgumentNullException.ThrowIfNull(context);

    var metadata = context.Features.Get<IReverseProxyFeature>()?.Route.Config.Metadata;
    if (context.Features.Get<CredProxRequestState>() is { } state
        && metadata is not null
        && metadata.TryGetValue(MetadataKey, out var version))
    {
        // The outbound request is the one to shape; the caller's own copy of the
        // header, if any, is replaced rather than merged.
        state.ProxyRequest.Headers.Remove(HeaderName);
        state.ProxyRequest.Headers.TryAddWithoutValidation(HeaderName, version);
    }

    return ValueTask.CompletedTask;
}
```

### An IResponseFeature: renaming a JSON field, with a size cap

From [`samples/Pagination/RenameFieldFeature.cs`](../samples/Pagination/RenameFieldFeature.cs).
A route with `"Shape.RenameField": "full_name:name"` gets that top-level field renamed in
2xx JSON responses. It buffers at most 64 KiB; a larger body fails the response rather
than passing through unrenamed.

```csharp
public async ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
{
    ArgumentNullException.ThrowIfNull(context);

    var metadata = context.Features.Get<IReverseProxyFeature>()?.Route.Config.Metadata;
    if (context.Features.Get<CredProxRequestState>()?.ProxyResponse is not { } response
        || metadata is null
        || !metadata.TryGetValue(MetadataKey, out var rename)
        || rename.Split(':') is not [var from, var to]
        || !response.IsSuccessStatusCode
        || !JsonBodies.IsPlainJson(response.Content))
    {
        return;
    }

    // Reading the body takes ownership of it: from here on this feature must put
    // a complete body back, or fail the response.
    var body = await JsonBodies.ReadCappedAsync(response.Content, MaxBytes, cancellationToken)
        ?? throw new InvalidOperationException("The response body is over the rename feature's size cap.");

    if (JsonNode.Parse(body) is JsonObject root && root.Remove(from, out var value))
    {
        root[to] = value;
        body = JsonSerializer.SerializeToUtf8Bytes(root);
    }

    var original = response.Content;
    response.Content = JsonBodies.Replace(original, body);
    original.Dispose();
}
```

`JsonBodies` in the same folder holds the shared checks: plain (uncompressed) JSON, a
capped read, and new content that keeps the original content headers.

### An IPipelineFeature: following pagination

[`samples/Pagination`](../samples/Pagination) is the worked example: a handler that
follows RFC 8288 `rel="next"` links for GET requests on routes that opt in, and returns
one response with the pages' items merged. It shows the parts that are easy to get wrong:
each follow-up is a `ProxyRequestCloner.Clone` of the previous page's request, so it
carries the credential (attached before the handler runs) and the message options that
refresh-on-401 and the response features need; a next link on another origin is refused,
not followed; and page and byte caps end the walk with a 502 problem response instead of
a partial result.

### Caveats

- **Buffering gives up streaming.** A feature that reads a whole body holds it in memory
  and delays the first byte to the caller. Cap every buffer, and leave streaming routes
  (server-sent events, downloads) alone.
- **Compressed bodies.** CredProx does not decompress vendor responses. A feature that
  parses bodies should skip encoded ones, or, on routes it owns, drop the caller's
  `Accept-Encoding` before the call as the pagination sample does.
- **Response features run per upstream response,** not per caller request. Under a
  pipeline feature that makes several calls they run once for each, so make them safe to
  run more than once on one request.
- **Follow-up calls skip the request stage.** Destination resolution, the allow-lists and
  credential attachment ran on the caller's request. A pipeline feature that sends more
  requests must keep them to the destination it was given (the sample allows the same
  scheme, host and port only), and credentials outside headers (a query-string key) or
  signatures over the first request (`Hmac`) do not carry over to a clone.
- **Refusals.** Return `CredProxProblemResponses.CreateResponse` from a handler or call
  `state.AbortAsync` from a request feature. Use your own code prefix: `credprox.*`
  codes belong to the library and its [error catalogue](reference/errors.md).
- **Experimental.** The three contracts, `CredProxRequestState` and `ProxyRequestCloner`
  carry `[Experimental("CREDPROX001")]`; an upgrade can change them.

## The rules that make a package first-class

- **No `InternalsVisibleTo` outside the repository.** The built-in core opens its
  internals to this repository's own test, bench and fuzz projects and to the companion
  packages that ship in lockstep with it (`CredProx.Identity`, `CredProx.Azure`,
  ADR-0007); nothing outside this repository gets them. An extension package must
  compile against the public surface alone — if something you need is internal, that is
  an API gap worth an issue.
- **Unregistered names are refused at startup, never ignored.** A credential section
  naming a `Type` nobody registered fails startup, and there is no discovery scan and
  no default fallback. Your package must call its registration explicitly; the error
  names the missing type so the host author knows what to reference.
- **One registration call, plain config.** Follow the built-ins: one extension method
  chained on `CredProxBuilder`, an options class bound from a configuration section, and
  a validator, so bad configuration stops startup with a precise message instead of
  failing the first request. Ship a `README.md` that names the call and the
  configuration keys.
- **Secret values never leave the accessor.** Resolve through `ISecretAccessor` per use;
  never store a secret in a long-lived field, log one, or place one in an error message.
  Messages thrown out of a contract name the credential and the failure kind, never a
  value: CredProx's catch-alls report the exception's type (not its text) to the log and
  the health report, so a message that does carry a value is still not echoed — but the
  discipline is yours, and `CredProx.Testing`'s `CapturedLogSink.AssertNoSecretValues`
  proves it.
- **Prove behavior, not just compilation.** Derive your tests from the conformance
  suites (`CredentialProviderConformanceTests`, `SecretSourceConformanceTests`,
  `TokenCacheConformanceTests`): refresh-on-401, single-flight, cache scoping and secret
  hygiene are checked the same way for plugins as for built-ins.
- **Mark what is still moving.** New public API that may change before 1.0 carries
  `[Experimental("CREDPROX001")]`, the same stamp the core's plugin-facing surfaces use.

## Where to look next

- [`src/CredProx/README.md`](../src/CredProx/README.md) — the package map and the seam
  list beside the core's own registration calls.
- [`samples/CustomPlugin`](../samples/CustomPlugin) — the template end to end.
- [`samples/Pagination`](../samples/Pagination) — request, response and pipeline features,
  with pagination as the worked pipeline feature.
- [Vendor guides](vendors/README.md): vendor integrations as configuration only.

# Observability

CredProx emits what only CredProx knows: its own pipeline cost, its refusals, its
configuration reloads, its scrubbing redactions, and the tags that tie a request to its
route, caller, credential and destination. Everything else — total latency, upstream
latency, the request span — already comes from ASP.NET Core (`http.server.request.duration`),
HttpClient (`http.client.request.duration`) and YARP's and hosting's activities. CredProx
does not duplicate them.

## Wiring

The meter and the activity source are both named `CredProx`, and their version is the
assembly's informational version (the package version), never a hard-coded string:

```csharp
builder.Services.AddOpenTelemetry()
    .WithMetrics(m => m
        .AddMeter("CredProx")          // CredProx core + CredProx.Operations metering
        .AddOtlpExporter())
    .WithTracing(t => t
        .AddSource("CredProx")         // token.fetch, credential.exchange, enriched request spans
        .AddSource("Yarp.ReverseProxy")
        .AddHttpClientInstrumentation() // http.client.request.duration
        .AddOtlpExporter());
```

On the ASP.NET Core side keep the default `http.server.request.duration` (the hosting
instrumentation is on by default in .NET 8+). `samples/AiGateway` carries a complete local
setup: OTLP export by default, console export by configuration.

## Instruments CredProx adds

| Instrument | Kind | Unit | Tags | Meaning |
|---|---|---|---|---|
| `credprox.pipeline.duration` | histogram | `s` | `credprox.route`, `outcome` (`forwarded`\|`refused`) | Time CredProx's own request features take before forwarding. Excludes the upstream call by construction. The "what does CredProx cost" trend line. |
| `credprox.requests.refused` | counter | — | `credprox.problem_code`, `credprox.route`, `credprox.caller` | Every problem response CredProx produces, counted once at the single short-circuit point. The one counter to chart for refusals. |
| `credprox.config.reloads` | counter | — | `outcome` (`applied`\|`refused`\|`held`\|`unchanged`) | Configuration reload outcomes. |
| `credprox.config.generation` | gauge | — | — | The current configuration generation; advances on every applied reload. |
| `credprox.scrub.redactions` | counter | — | `credprox.route`, `credprox.credential` | Secret values redacted from upstream responses (headers, body, trailers), by route and credential name — never by value. A security signal worth an alert. |
| `credprox.token.fetches` | counter | — | `credprox.credential`, `outcome` | Token fetch attempts. |
| `credprox.token.cache` | counter | — | `credprox.credential`, `result` (`hit`\|`miss`) | Token cache results. |
| `credprox.token.fetch.duration` | histogram | `s` | `credprox.credential` | Token fetch latency. |
| `credprox.caller_throttle.rejections` | counter | — | `credprox.caller`, `credprox.cluster` | Caller budget rejections (429). |
| `credprox.killswitch.rejections` | counter | — | `credprox.kind`, `credprox.caller`/`credprox.cluster` | Kill-switch refusals (503). |

The Operations metering instruments (`credprox.requests`, the byte histograms, the token
usage counters) are documented in [metrics.md](metrics.md); they ride the same meter.

Every tag value is a configuration name, a route id, a registry caller id or a fixed
bucket. A key, token, header value or path parameter never becomes a tag: series
cardinality is bounded by configuration, not by traffic.

## Tracing

No new spans on the hot path. The request activity that hosting or YARP already starts is
enriched with `credprox.route`, `credprox.caller`, `credprox.credential`,
`credprox.destination`, `credprox.outcome` and, on a refusal, `credprox.problem_code`.
Two spans exist for the remote credential calls: `token.fetch` (the token cache's own) and
`credential.exchange` (the wire call beneath it — login exchange, token exchange, key set).

## Logging

Every refusal logs once at Information with the problem code, route and caller (no
secrets), under a stable EventId (`7001 CredProxRefused`). Reload outcomes log through
the registry providers' existing lines (Information on a successful rebind, Error on a
failed one). Nothing logs per successful request — the metrics cover that.

## Charts that matter

1. Overhead p50/p95 of `credprox.pipeline.duration` per route — the cost CredProx adds.
2. Refusals by `credprox.problem_code` — which control is firing.
3. Token cache hit ratio — `credprox.token.cache` hits over hits+misses.
4. Upstream latency — `http.server.request.duration` minus `credprox.pipeline.duration`,
   or YARP's own upstream timer.
5. Circuit state — the Operations resilience signals.
6. Reload outcomes — `credprox.config.reloads` by outcome, with the generation gauge.
7. Redactions — `credprox.scrub.redactions` by route and credential.

## Alert suggestions

1. `credprox.scrub.redactions` rising on a route that never echoed a secret: the vendor
   started reflecting the credential.
2. `credprox.config.reloads{outcome="refused"}` or `{outcome="held"}` nonzero: a reload
   failed or is held; the previous configuration is still serving.
3. `credprox.pipeline.duration` p95 crossing the budget you set for the route: a feature
   regressed, or a secret source is slow.
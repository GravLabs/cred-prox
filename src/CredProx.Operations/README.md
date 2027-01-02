# CredProx.Operations

The operations add-on for [CredProx](https://github.com/GravLabs/cred-prox), the outbound
credential broker for .NET built on YARP. Install it when the proxy needs outbound rate
limits, retries and circuit breakers, credential health checks, or the generic half of
metering; token-usage metering for LLM APIs such as OpenAI and Anthropic lives in
[CredProx.AI](../CredProx.AI/README.md).

## Install

```bash
dotnet add package CredProx.Operations
```

Targets `net10.0` and `net11.0`.

## Register

```csharp
builder.Services.AddCredProx(builder.Configuration)
    .AddOperations();

// ...
var app = builder.Build();
app.MapHealthChecks("/health"); // the "credprox" health check, when CredProx:Health is present
app.MapReverseProxy();
```

```jsonc
{
  "CredProx": {
    "Throttling": {
      "Clusters": {
        "vendor": { "PermitsPerInterval": 5, "Interval": "00:00:01", "QueueLimit": 2, "MaxQueueWait": "00:00:01" }
      }
    },
    "Resilience": { "MaxRetries": 2 },
    "Health": { "ProbeInterval": "00:05:00", "ProbeTimeout": "00:00:10" },
    "Metering": { "MaxUsageParseBytes": 1048576 }
  }
}
```

`.AddOperations()` turns on each feature whose section is present and nothing else. A
section configured without `.AddOperations()` refuses startup, naming the package to add, so
a configured limit never sits unused.

## Configuration

| Section | What it does |
|---|---|
| `CredProx:Throttling` | per-cluster rate and concurrency limits with a bounded queue; a full queue or an exceeded `MaxQueueWait` answers `429 credprox.throttled` with `Retry-After`, and a vendor `429` pauses its cluster, or only the request's credential partition when it has one (`PauseOnVendorThrottle`, `MaxPause`) |
| `CredProx:Resilience` | attempt timeout, retries (idempotent methods unless `RetryNonIdempotent`) and a per-cluster circuit breaker; an open circuit answers `503 credprox.upstream_unavailable` |
| `CredProx:Health` | background probes (token obtainable, client certificate expiry) feeding the `credprox` health check and health metrics; `ProbeInterval` (default 5 minutes), `ProbeTimeout` (default 10 seconds, after which the probe reports Unhealthy), `CertWarningDays` (default 30); `Enabled: false` registers nothing |
| `CredProx:Metering` | request, byte and LLM token-usage metrics; `MaxUsageParseBytes` (default 1 MiB), `MaxReportedTokensPerField` |

Token counting is opted in per route with the route metadata
`"CredProx.AI.Usage": "openai"` or `"anthropic"` (or the `Format` of your own
`IUsageReader`); the readers that serve those names ship in the CredProx.AI package,
which `AddAi()` registers. Both formats read non-streaming JSON responses and
server-sent event (SSE) streams without buffering the caller's stream; usage the
vendor does not report stays unmetered rather than estimated.

Time spans for throttling and health are limited to about 49.7 days. Every key and default is
in the
[configuration reference](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/configuration.md).

## Documentation

- [`Operations` sample](https://github.com/GravLabs/cred-prox/tree/main/samples/Operations)
- [Metrics and token usage](https://github.com/GravLabs/cred-prox/blob/main/docs/operations/metrics.md)
- [Running in production](https://github.com/GravLabs/cred-prox/blob/main/docs/production.md)
  and the [secure hosting guide](https://github.com/GravLabs/cred-prox/blob/main/docs/secure-hosting.md)
  (protecting the health and metrics endpoints)
- [Error codes](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/errors.md)

## License

MIT. See [LICENSE](https://github.com/GravLabs/cred-prox/blob/main/LICENSE).

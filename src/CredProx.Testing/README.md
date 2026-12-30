# CredProx.Testing

Test helpers for [CredProx](https://github.com/GravLabs/cred-prox) plugin authors: the fakes
and conformance suites the built-in credential types, secret sources and token cache are
tested with. Reference it from a test project when you write a credential type, secret source
or token cache, to prove your plugin behaves like the built-ins on secret hygiene,
refresh-on-401, single-flight token fetches and cache scoping.

## Install

```bash
dotnet add package CredProx.Testing
```

Add it to your xUnit test project only; it is never registered in a host. Targets `net10.0`
and `net11.0`.

## Use

Derive from a conformance suite and describe your plugin; the suite's tests run against it:

```csharp
using CredProx.Testing;

public sealed class VendorSessionConformanceTests
    : CachingCredentialProviderConformanceTests<VendorSessionProvider, VendorSessionOptions>
{
    protected override string CredentialTypeName => "VendorSession";

    protected override IReadOnlyDictionary<string, string?> CredentialConfig { get; } =
        new Dictionary<string, string?>
        {
            ["Type"] = "VendorSession",
            ["LoginEndpoint"] = "https://vendor.example/login",
            ["Secret"] = "secret:vendor-secret",
        };

    protected override IReadOnlyDictionary<string, string?> SecretConfig { get; } =
        new Dictionary<string, string?> { ["vendor-secret"] = "conformance-secret" };

    // Values that must never appear in a log line.
    protected override IReadOnlyList<string> SecretValues { get; } = ["conformance-secret"];
}
```

| Suite | Checks |
|---|---|
| `CredentialProviderConformanceTests<TProvider, TOptions>` | acquisition through the real binder and secret scoping, failure hygiene, no secret in logs |
| `CachingCredentialProviderConformanceTests<TProvider, TOptions>` | the above plus single-flight token fetches, refresh-on-401 and per-partition failure isolation, for providers that cache through `ITokenCache` |
| `SecretSourceConformanceTests<TSource>` | secret scoping and resolution |
| `TokenCacheConformanceTests<TCache>` | keying, single-flight and expiry |

| Helper | What it does |
|---|---|
| `FakeUpstream` | an `HttpMessageHandler` standing in for the vendor API: scripted responses (`Enqueue`), a catch-all `Responder`, recorded `Requests`, `Reset` |
| `FakeTokenServer` | the same for a token endpoint: hands out fresh tokens and records request bodies |
| `CapturedLogSink` | an `ILoggerProvider` that captures log lines; `AssertNoSecretValues(...)` fails if a secret reached the logs |
| `StubHttpClientFactory` | an `IHttpClientFactory` over a single handler |

## Configuration

This package reads no configuration; the suites build a host from the configuration your test
class supplies.

## Documentation

- [`CustomPlugin` sample](https://github.com/GravLabs/cred-prox/tree/main/samples/CustomPlugin):
  a complete credential type conformance-tested with this package
- [Extending CredProx](https://github.com/GravLabs/cred-prox/blob/main/docs/extending.md)

## License

MIT. See [LICENSE](https://github.com/GravLabs/cred-prox/blob/main/LICENSE).

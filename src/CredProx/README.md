# CredProx

CredProx is an outbound credential broker for .NET, built on
[YARP](https://github.com/dotnet/yarp): callers (services, scripts, AI agents) send requests
to third-party APIs **without secrets**, and CredProx attaches the right credential, enforces
per-caller policy and forwards the request. This is the core package; every CredProx host
installs it.

Each vendor integration is configuration, not vendor-specific C#. The core ships the token
cache, secret references, destinations and mTLS connections, caller API keys and operation
allow-lists, the kill switch, response scrubbing, audit, and the `StaticKey`, `Hmac` and
`LoginExchange` credential types. A plugin registers its own type with the public
`AddCredProxCredentialType<TProvider, TOptions>(typeName)` and may refuse a request
without a vendor call with `CredentialRefusalException`. Add-on packages bring the rest;
see Packages below.

## Install

```bash
dotnet add package CredProx
```

Targets `net10.0` and `net11.0`.

## Register

```csharp
var builder = WebApplication.CreateBuilder(args);

// Credentials, secrets, destinations and callers, all read from the CredProx section.
builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity(); // CredProx.Identity: this example uses an OAuth credential type

// The YARP proxy, with the CredProx pipeline added to it.
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();
app.MapReverseProxy();
app.Run();
```

```json
{
  "CredProx": {
    "Credentials": {
      "graph": {
        "Type": "OAuthClientCredentials",
        "TokenEndpoint": "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token",
        "ClientId": "<app-client-id>",
        "Scope": "https://graph.microsoft.com/.default",
        "ClientSecret": "secret:graph-client-secret"
      }
    },
    "Secrets": { "graph-client-secret": "<app-client-secret>" }
  },
  "ReverseProxy": {
    "Routes": {
      "graph": {
        "ClusterId": "graph",
        "Match": { "Path": "/graph/{**catch-all}" },
        "Transforms": [ { "PathRemovePrefix": "/graph" } ],
        "Metadata": { "CredProx.Credential": "graph" }
      }
    },
    "Clusters": {
      "graph": { "Destinations": { "graph": { "Address": "https://graph.microsoft.com/" } } }
    }
  }
}
```

A caller sends `GET /graph/v1.0/users` with no `Authorization` header; Microsoft Graph
receives an Entra access token. Keep real secrets out of `appsettings.json`: a `secret:`
reference resolves against any configuration source (environment variables, Azure Key Vault,
user secrets).

## Configuration

The core reads these sections of `CredProx` (a route picks its credential with the
`CredProx.Credential` route metadata):

| Section | What it holds |
|---|---|
| `CredProx:Credentials` | one entry per credential; `Type` selects `StaticKey`, `Hmac`, `LoginExchange` or an add-on type |
| `CredProx:Secrets` | named secrets that `secret:<name>` references resolve to |
| `CredProx:Destinations`, `CredProx:Connections` | destination partitioning, and client certificates for mTLS |
| `CredProx:Callers`, `CredProx:CallerAuth` | caller identities, API key hashes, operation allow-lists and budgets; the caller key header |
| `CredProx:KillSwitch` | cluster and caller ids to refuse with `503` |
| `CredProx:Scrubbing`, `CredProx:Errors`, `CredProx:Audit` | response scrubbing, vendor error normalisation, audit records |

Unknown keys and unresolvable `secret:` references refuse startup. Every key, default and
allowed value is in the
[configuration reference](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/configuration.md).

## Packages

| Package | Purpose |
|---|---|
| `CredProx` | this package: the host core, caller API keys, `StaticKey`, `Hmac` signing and `LoginExchange` |
| `CredProx.Abstractions` | the plugin contracts: credential types, secret sources, caller authenticators, pipeline features |
| `CredProx.Azure` | the `TokenCredential` credential type: Entra tokens from an Azure SDK credential such as a managed identity, with no stored secret |
| `CredProx.Identity` | the `OAuthClientCredentials`, `TokenExchange` and `JwtAssertion` credential types, and inbound caller (agent) tokens validated as Entra / OIDC access tokens |
| `CredProx.Operations` | throttling with `Retry-After`, retries and circuit breakers, credential health probes, and the generic metering leg (requests, bytes). Connection upgrades pass through: WebSocket and HTTP/2 extended CONNECT requests are forwarded with the request governance applied, and are refused with `403` while response scrubbing is on |
| `CredProx.AI` | LLM token-usage metering for OpenAI- and Anthropic-shaped responses behind the public `IUsageReader`, streaming (SSE) included; per-caller model allow-lists and credential key pools |
| `CredProx.Testing` | fakes and the conformance suites the built-in plugins are tested with |

Each add-on installs beside `CredProx` and registers with one chained call on
`AddCredProx(...)`: `.AddIdentity()`, `.AddAzure(credential)` or `.AddOperations()`.

## Extending

Credential types (`WithCredentialType<TProvider, TOptions>(typeName)`), caller
authenticators (`WithCallerAuthenticator<T>()`), caller registry validators and
contributors, secret sources and pipeline features all plug in through the same seams the
built-ins use. See the
[extending guide](https://github.com/GravLabs/cred-prox/blob/main/docs/extending.md) and the
[`CustomPlugin` sample](https://github.com/GravLabs/cred-prox/tree/main/samples/CustomPlugin).

## Documentation

- [Documentation index](https://github.com/GravLabs/cred-prox/blob/main/docs/README.md)
- [Configuration reference](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/configuration.md)
  and [error codes](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/errors.md)
- [Architecture](https://github.com/GravLabs/cred-prox/blob/main/docs/architecture.md)
- [Running in production](https://github.com/GravLabs/cred-prox/blob/main/docs/production.md)
  and the [secure hosting guide](https://github.com/GravLabs/cred-prox/blob/main/docs/secure-hosting.md)
- [Vendor guides](https://github.com/GravLabs/cred-prox/blob/main/docs/vendors/README.md)
  and [samples](https://github.com/GravLabs/cred-prox/tree/main/samples)
- [Upgrading](https://github.com/GravLabs/cred-prox/blob/main/docs/upgrading.md)
  and the [changelog](https://github.com/GravLabs/cred-prox/blob/main/CHANGELOG.md)

The public API is stable within a minor version (`0.x.*`); APIs marked `[Experimental]` may
change before 1.0.

## License

MIT. See [LICENSE](https://github.com/GravLabs/cred-prox/blob/main/LICENSE).

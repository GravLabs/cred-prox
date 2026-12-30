# CredProx

**Keep API secrets out of your apps and AI agents.**

CredProx is a credential-injecting reverse proxy for .NET, built on
[YARP](https://github.com/dotnet/yarp). Your callers send plain requests; CredProx attaches the
right credential, enforces what each caller may do, and forwards the call to the vendor API.

[![NuGet](https://img.shields.io/nuget/v/CredProx.svg?label=NuGet)](https://www.nuget.org/packages/CredProx)
[![Downloads](https://img.shields.io/nuget/dt/CredProx.svg)](https://www.nuget.org/packages/CredProx)
[![CI](https://github.com/GravLabs/cred-prox/actions/workflows/ci.yml/badge.svg)](https://github.com/GravLabs/cred-prox/actions/workflows/ci.yml)
[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4.svg)](https://dotnet.microsoft.com/download/dotnet/10.0)
[![.NET 11](https://img.shields.io/badge/.NET-11-512BD4.svg)](https://dotnet.microsoft.com/download/dotnet/11.0)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

```mermaid
flowchart LR
    A["Your app or AI agent<br/>(no vendor secrets)"] -->|plain request| P["CredProx<br/>caller policy · credential attach · scrubbing"]
    P -->|request + credential| V["Vendor API<br/>(Graph, OpenAI, Salesforce, …)"]
    S[("Secrets<br/>config · Key Vault")] -.-> P
```

## Why CredProx

- **Secrets stay in one place.** Apps, scripts and agents never see an API key, client secret
  or certificate. CredProx holds them, mints and caches the tokens, and refreshes them.
- **Made for AI agents.** An agent can authenticate with a short-lived Microsoft Entra (or any
  OpenID Connect) token, so it needs no long-lived secret at all. Its roles narrow exactly
  which vendor operations it may call.
- **Vendors are configuration, not code.** OAuth, API keys, HMAC signatures, mTLS and token
  exchange are built-in credential types. Adding a vendor is a config block, not a C# class.
- **Fails closed.** A route that names an unknown credential or destination stops startup
  instead of running half-configured. Turn on caller authentication and unknown callers get a
  `401`, and calls outside a caller's allow-list are refused. A vendor that echoes your
  credential back has it scrubbed from the response.

## How it works
A request enters the proxy pipeline, is checked against the caller policy (key or token,
allow-lists, kill switch), gets the route's credential attached — fetched, cached and
refreshed behind the scenes — and is forwarded to the vendor. The response is scrubbed of
any credential material before it reaches the caller, and an audit record is written.
Configuration changes apply live, without a restart. The full request path, the token
cache and the live-reload rules are in [docs/architecture.md](docs/architecture.md).

## When not to use CredProx
- **Your app already holds the secret safely and one caller is enough.** If a single service
  keeps its own client secret in Key Vault and nothing else needs the vendor, a direct
  SDK call is simpler than a proxy hop.
- **You need to transform request or response payloads.** CredProx forwards request
  bodies unchanged. On the way back it changes responses in two ways only: error
  normalisation (on by default, `CredProx:Errors:Enabled`) rewrites a text-like vendor
  4xx or 5xx body into a problem document with the original payload under
  `vendor_detail`, and the scrubber redacts an injected credential that any response
  reflects back. Apart from those, response payloads pass through unchanged.
- **Your vendor needs protocol work beyond headers and credentials** — custom pagination,
  batching, or vendor-specific SDK semantics — belongs in your app or an SDK, not the proxy.
- **You want a service mesh or a full API gateway.** CredProx is a credential-injecting
  reverse proxy, not a mesh, an API management plane, or a message broker.

## Install

```bash
dotnet add package CredProx
dotnet add package CredProx.Identity   # if your vendors use OAuth, or your callers use Entra/OIDC tokens
```

Requires .NET 10 or .NET 11. See [Packages](#packages) for the optional add-ons.

## Quick start

Register CredProx next to YARP, then describe the credential and the route in configuration:

```csharp
// One call registers the core defaults: token cache, the configuration-backed secret
// source, the built-in credential types, and the credentials and destinations below.
// Chained calls bring in the add-on packages you need.
builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity(); // CredProx.Identity — this config uses an OAuth type
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx(); // the proxy pipeline, also from config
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

A caller calls `/graph/v1.0/users` with no `Authorization` header; Microsoft Graph receives
an Entra access token that CredProx obtained, cached and refreshed:

```bash
curl -s "http://localhost:5000/graph/v1.0/users?\$top=1"
# a Graph directory-objects response — no Authorization header was sent
```

The smallest complete host is [`samples/QuickStart`](samples/QuickStart).

## Examples

| If you want to… | Example |
|---|---|
| Give AI agents short-lived, scoped access with no stored secret (Entra) | [AgentTokens](samples/AgentTokens) |
| Put an AI agent's tool calls behind per-agent allow-lists | [AgentEgress](samples/AgentEgress) |
| Front an AI provider: caller keys in, provider key injected, streaming intact | [AiGateway](samples/AiGateway) |
| Reach an Azure OpenAI deployment with a short-lived Entra token and no API key, per-caller deployment allow-lists | [AzureOpenAI](samples/AzureOpenAI) |
| Call Microsoft Graph or any Entra-protected API, with a secret or secretless | [MicrosoftGraph](samples/MicrosoftGraph) |
| Call Entra-protected APIs with the host's own managed identity, no secret | [MicrosoftGraph](samples/MicrosoftGraph) (secretless mode), [AzureOpenAI](samples/AzureOpenAI) |
| Keep the vendor's client secret in Azure Key Vault | [MicrosoftGraph](samples/MicrosoftGraph), [AzureContainerApps](samples/AzureContainerApps) |
| Run CredProx outside Azure (GitHub Actions, AKS) with no stored secret — workload identity federation | [WorkloadIdentityFederation](samples/WorkloadIdentityFederation) |
| OAuth client credentials end to end (cache, single-flight, refresh) | [OAuthKeycloak](samples/OAuthKeycloak) |
| OAuth plus a client certificate on every hop (ADP shape) | [ADP](samples/ADP) |
| Let Azure Data Factory ingest an awkward-sign-in API without any vendor secret in the factory | [DataFactory](samples/DataFactory) |
| Exchange a user's token for a per-user downstream token | [TokenExchange](samples/TokenExchange) |
| Authenticate callers with API keys kept as config | [CallerApiKey](samples/CallerApiKey) |
| Let a Power BI / Power Query report reach a vendor feed with its own caller key, no vendor password in the report | [PowerBI](samples/PowerBI) |
| Serve many customers' own vendor tenants from one backend: a per-request customer header picks each customer's instance URL and OAuth client; unlisted customers die at 400 before any vendor call | [SaaSConnector](samples/SaaSConnector) |

More samples, with what each one needs and how it is verified, are in
[samples/README.md](samples/README.md).

## Features

| | |
|---|---|
| **Credential types** | `StaticKey`, `Hmac` and `LoginExchange` in the core; `OAuthClientCredentials`, `TokenExchange` and `JwtAssertion` in `CredProx.Identity`; Azure `TokenCredential` (managed identity, service principal) in `CredProx.Azure` |
| **Token cache** | Per credential and partition (per user for token exchange), with single-flight refresh, early refresh and negative caching |
| **Secrets** | `secret:` references checked at startup; Key Vault and other stores plug in as an `IConfiguration` provider |
| **Caller identity** | Short-lived Entra / OIDC tokens with role-based rules, or API keys; per-caller vendor accounts; fail-closed operation allow-lists |
| **Destinations** | Static or templated, with fail-closed allow-lists; client certificates and mTLS per cluster, reloaded live |
| **Operations** | Throttling that honours `Retry-After`, retries and circuit breakers, credential health probes, usage metering for AI APIs (`CredProx.Operations`) |
| **Safety nets** | Per-vendor and per-caller kill switch from configuration; response scrubbing; an audit log with redaction; `401 credprox.consent_required` when a user still has to consent |
| **Live reload** | Configuration changes apply without a restart; while a watched config file fails to load, CredProx keeps serving its last good state ([details](docs/production.md#10-a-bad-config-save--what-the-library-does)) |
| **Extensible** | Write your own credential type, caller authenticator or secret source against `CredProx.Abstractions`; `CredProx.Testing` ships the conformance suites the built-ins use; a community preset can package a vendor's fixed settings (the library itself ships none) |

## Vendors

Copy-paste configuration for [Microsoft Graph](docs/vendors/graph.md), [OpenAI](docs/vendors/openai.md),
[Google APIs](docs/vendors/google.md), [Salesforce](docs/vendors/salesforce.md),
[ServiceNow](docs/vendors/servicenow.md), [Workday](docs/vendors/workday.md),
[ADP](docs/vendors/adp.md), [GitHub Apps](docs/vendors/github-apps.md),
[Slack](docs/vendors/slack.md), [Stripe](docs/vendors/stripe.md) and
[Atlassian](docs/vendors/atlassian.md). Each guide covers the auth model, the secrets it needs,
scopes and gotchas. Each guide's main config block is bound through the real startup validation
in CI, so a misspelled key or a dangling reference fails the build rather than your deploy.

## Packages

| Package | NuGet | Use it for |
|---|---|---|
| `CredProx` | [![NuGet](https://img.shields.io/nuget/v/CredProx.svg)](https://www.nuget.org/packages/CredProx) | The core: proxy pipeline, token cache, secrets, caller API keys, `StaticKey`, `Hmac`, `LoginExchange`, audit. Every host needs it. |
| `CredProx.Identity` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Identity.svg)](https://www.nuget.org/packages/CredProx.Identity) | OAuth credential types, and callers that authenticate with Entra / OIDC tokens |
| `CredProx.Operations` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Operations.svg)](https://www.nuget.org/packages/CredProx.Operations) | Throttling, retries, circuit breakers, health probes and usage metering |
| `CredProx.Azure` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Azure.svg)](https://www.nuget.org/packages/CredProx.Azure) | Entra tokens through Azure identity (managed identity, service principal) |
| `CredProx.Abstractions` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Abstractions.svg)](https://www.nuget.org/packages/CredProx.Abstractions) | The public contracts, for writing your own extensions |
| `CredProx.Testing` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Testing.svg)](https://www.nuget.org/packages/CredProx.Testing) | Fakes and conformance suites for testing an extension you wrote |

Each package's own README has its install line, its one registration call and the
configuration it reads.

## Documentation

- [Architecture](docs/architecture.md): the request path stage by stage, the token cache,
  and the live-reload rules
- [Configuration reference](docs/reference/configuration.md): every `CredProx` section and
  key, generated from the source and checked in CI
- [Error catalogue](docs/reference/errors.md): every `credprox.*` problem code, its status
  and what to do about it
- [Production checklist](docs/production.md): hosting, secrets, startup validation, the kill
  switch, scrubbing, and running several instances
- [Upgrading](docs/upgrading.md): what changes between versions and what to do
- [Extending CredProx](docs/extending.md): your own credential types, authenticators and secret sources
- [Compatibility](docs/consumer-compatibility.md): supported host shapes; trimming and
  NativeAOT are not supported yet
- [Changelog](CHANGELOG.md)

## Status

CredProx is pre-1.0 and actively developed. Breaking changes land only in minor versions and are
listed in the [CHANGELOG](CHANGELOG.md); [docs/upgrading.md](docs/upgrading.md) walks through the
changes that need work on your side. APIs
marked `[Experimental]` (including the caller-authentication extension points) may still change
before 1.0.

## Security

- Report vulnerabilities privately through GitHub's [private vulnerability reporting](https://github.com/GravLabs/cred-prox/security/advisories/new); see [SECURITY.md](SECURITY.md).
- Caller API keys must be high-entropy random values (128 bits or more): the caller registry
  stores them as unsalted SHA-256 hashes, a lookup index rather than a password store.
- Audit records and logs carry credential **names**, never values.
- The caller's own `Authorization` and `Cookie` headers are not forwarded to vendors.
- Response scrubbing inspects text bodies, header values and trailer values. What it cannot
  inspect, and the fail-closed option that refuses those responses, is in
  [docs/production.md §11](docs/production.md#11-what-response-scrubbing-can-and-cannot-inspect).

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the build, the tests and
the coverage gates; [docs/extending.md](docs/extending.md) is the place to start for a new
credential type, authenticator or secret source.

## License

[MIT](LICENSE)

# CredProx

**Keep API secrets out of your apps and AI agents.**

CredProx is a credential-injecting reverse proxy for .NET, built on
[YARP](https://github.com/dotnet/yarp). Your callers send plain requests. CredProx checks who
is calling, attaches the right credential, and forwards the call to the vendor API.

It is for .NET teams whose services, scripts, AI agents or low-code tools (Power BI, Azure
Data Factory) call third-party APIs, and who want the secrets for those APIs held in one
place instead of copied into every caller.

[![NuGet](https://img.shields.io/nuget/v/CredProx.svg?label=NuGet)](https://www.nuget.org/packages/CredProx)
[![Downloads](https://img.shields.io/nuget/dt/CredProx.svg)](https://www.nuget.org/packages/CredProx)
[![CI](https://github.com/GravLabs/cred-prox/actions/workflows/ci.yml/badge.svg)](https://github.com/GravLabs/cred-prox/actions/workflows/ci.yml)
[![.NET 10](https://img.shields.io/badge/.NET-10-512BD4.svg)](https://dotnet.microsoft.com/download/dotnet/10.0)
[![.NET 11](https://img.shields.io/badge/.NET-11-512BD4.svg)](https://dotnet.microsoft.com/download/dotnet/11.0)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

## Why CredProx

- **Secrets stay in one place.** Apps, scripts and agents never see an API key, client secret
  or certificate. CredProx holds them, mints and caches the tokens, and refreshes them.
- **Made for AI agents.** An agent can authenticate with a short-lived Microsoft Entra (or any
  OpenID Connect) token, so it needs no long-lived secret at all. Its roles decide exactly
  which vendor operations it may call.
- **Vendors are configuration, not code.** OAuth, API keys, HMAC signatures, mTLS, session
  logins and token exchange are built-in credential types. A new vendor is a config block.
- **Fails closed.** A route that names an unknown credential or destination stops startup.
  With caller authentication on, unknown callers get `401` and calls outside a caller's
  allow-list are refused. A credential that a vendor echoes back is scrubbed from the response.
- **Built for pipelines, not just apps.** Data and CI pipelines are where secrets tend to
  sprawl: copied into factory linked services, report connections, build variables. Point
  them at CredProx instead, and the pipeline holds at most a caller key while CredProx
  handles the vendor's sign-in:
  - **Data pipelines:** Azure Data Factory and other ETL tools ingest from an awkward-login
    API with no vendor secret in the factory ([DataFactory](samples/DataFactory)).
  - **Reports:** a Power BI or Power Query report reaches a vendor feed with its own
    revocable caller key ([PowerBI](samples/PowerBI)).
  - **CI/CD:** GitHub Actions and Kubernetes jobs reach Entra-protected APIs with workload
    identity federation and no stored secret ([WorkloadIdentityFederation](samples/WorkloadIdentityFederation)).

### Other common uses

| Use case | What CredProx does | Example |
|---|---|---|
| AI agents and tool calls | Short-lived agent identity, per-agent allow-lists of vendor operations | [AgentTokens](samples/AgentTokens), [AgentEgress](samples/AgentEgress) |
| AI provider gateway | Caller keys in, provider key injected, streaming intact, token usage metered | [AiGateway](samples/AiGateway), [AzureOpenAI](samples/AzureOpenAI) |
| Multi-tenant SaaS connectors | One backend serves each customer's own vendor tenant, picked per request | [SaaSConnector](samples/SaaSConnector) |
| Per-user or per-caller vendor accounts | Each caller is served by its own vendor credentials or a per-user exchanged token | [PerCallerCredentials](samples/PerCallerCredentials), [TokenExchange](samples/TokenExchange) |
| Scripts and internal tools | A one-off script or admin tool calls Graph or a SaaS API without anyone handling the secret | [MicrosoftGraph](samples/MicrosoftGraph), [CallerApiKey](samples/CallerApiKey) |
| Legacy and awkward vendors | Session logins, cookies, HMAC signing and client certificates handled as configuration | [LoginExchange](samples/LoginExchange), [HmacSigning](samples/HmacSigning), [MutualTls](samples/MutualTls) |

## Quick start

This takes about a minute and needs only the .NET 10 or 11 SDK. The proxy adds an API key to
every call to the public [postman-echo.com](https://postman-echo.com) service, which shows back
the headers it received.

```bash
dotnet new web -n EchoProxy && cd EchoProxy
dotnet add package CredProx
```

Replace `Program.cs`:

```csharp
var builder = WebApplication.CreateBuilder(args);

builder.Services.AddCredProx(builder.Configuration);   // credentials, secrets, token cache
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();                                     // the proxy pipeline

var app = builder.Build();
app.MapReverseProxy();
app.Run();
```

Add the credential and the route to `appsettings.json`:

```json
{
  "CredProx": {
    "Credentials": {
      "echo-key": { "Type": "StaticKey", "Name": "X-API-Key", "Secret": "secret:echo-key" }
    },
    "Secrets": { "echo-key": "<demo-api-key>" }
  },
  "ReverseProxy": {
    "Routes": {
      "echo": {
        "ClusterId": "echo",
        "Match": { "Path": "/echo/{**catch-all}" },
        "Transforms": [ { "PathRemovePrefix": "/echo" } ],
        "Metadata": { "CredProx.Credential": "echo-key" }
      }
    },
    "Clusters": {
      "echo": { "Destinations": { "echo": { "Address": "https://postman-echo.com/" } } }
    }
  }
}
```

Run it, then call the proxy with no credential:

```bash
dotnet run -- --urls http://localhost:5080
curl -s http://localhost:5080/echo/headers
```

The echo service received an `X-API-Key` header the caller never sent. Response scrubbing, on
by default, replaces the key's value with `[redacted]` before the response reaches the caller.
In production the secret comes from Key Vault or another secret store, not `appsettings.json`.

[`samples/QuickStart`](samples/QuickStart) is the same host with an offline check.

## How it works

![How CredProx works: your app or AI agent sends a plain request; CredProx checks the caller, attaches the credential from your secrets and forwards it to the vendor API](docs/images/how-it-works.svg)

1. A request enters the YARP pipeline and is checked against the caller policy: API key or
   token, operation allow-lists, budgets and the kill switch.
2. The route's credential is attached. CredProx fetches, caches and refreshes it.
3. The request goes to the vendor.
4. The response is scrubbed of credential material, and an audit record is written.

Configuration changes apply live, without a restart. The full request path, the token cache
and the reload rules are in [docs/architecture.md](docs/architecture.md).

## When not to use CredProx

- **One service already holds the secret safely, and nothing else needs the vendor.** A direct
  SDK call is simpler than a proxy hop.
- **You want a service mesh or a full API gateway.** CredProx is not a mesh, an API
  management plane or a message broker.
- **You want rich payload shaping with no code.** Out of the box, CredProx forwards request
  bodies unchanged and changes responses in two ways only: error normalisation (on by
  default, `CredProx:Errors:Enabled`) turns a text-like vendor 4xx or 5xx body into a
  problem document with the original under `vendor_detail`, and the scrubber redacts a
  credential that a response echoes. Anything more is code you write, as below.

### Payload shaping, pagination and batching are extensions

CredProx is built to be extended in the request path. Through `CredProx.Abstractions` you can:

- **rewrite the outbound request** (headers, path, query or body) with an `IRequestFeature`,
  or with a standard YARP request transform;
- **inspect or replace the response** (headers and body) with an `IResponseFeature`, before
  the caller sees a byte; a feature that fails ends the response rather than forwarding raw
  vendor bytes;
- **make several upstream calls for one caller request** with an `IPipelineFeature`, which
  wraps the outbound call as a `DelegatingHandler`. That is how built-in throttling and
  retries work, and it is where you would follow a vendor's pagination and merge pages, or
  split and batch requests.

These extension points are marked `[Experimental]` and may still change before 1.0. Merging
pages means buffering, which gives up streaming for that route, so cap the size. Pipeline
features run outside the response features: scrubbing and error normalisation apply to
every upstream response a pipeline feature receives, so merged pages are scrubbed pages,
and metering records the caller's request once with the size of the final response. A
feature's `Order` decides whether throttling and retries wrap each page. See
[docs/extending.md](docs/extending.md#shaping-requests-and-responses) for the stages and
[samples/Pagination](samples/Pagination) for a worked pipeline feature.

## Examples

Each example is a small runnable host with its own README and an offline check.
[samples/README.md](samples/README.md) lists what each one needs.

**AI agents and AI providers**

| If you want to… | Example |
|---|---|
| Give AI agents short-lived, scoped access with no stored secret (Entra) | [AgentTokens](samples/AgentTokens) |
| Put an AI agent's tool calls behind per-agent allow-lists | [AgentEgress](samples/AgentEgress) |
| Front an AI provider: caller keys in, provider key injected, streaming intact | [AiGateway](samples/AiGateway) |
| Call OpenAI directly with a static key, per-caller operations and token metering | [OpenAI](samples/OpenAI) |
| Reach Azure OpenAI with a short-lived Entra token, no API key, and per-caller deployment allow-lists | [AzureOpenAI](samples/AzureOpenAI) |
| Put caller keys, allow-lists and token metering in front of a local Foundry Local model | [FoundryLocalGateway](samples/FoundryLocalGateway) |
| Serve a local model and a cloud model behind one front, routed by configuration only | [FoundryLocalCloud](samples/FoundryLocalCloud) |
| Run the agent pattern (Entra caller token, gated tools) on a local Foundry Local model | [FoundryLocalAgent](samples/FoundryLocalAgent) |

**Microsoft and Azure**

| If you want to… | Example |
|---|---|
| Call Microsoft Graph or any Entra-protected API, with a client secret or the host's managed identity | [MicrosoftGraph](samples/MicrosoftGraph) |
| Keep the vendor's secrets in Azure Key Vault and deploy to Azure Container Apps | [AzureContainerApps](samples/AzureContainerApps), [MicrosoftGraph](samples/MicrosoftGraph) |
| Run outside Azure (GitHub Actions, AKS) with no stored secret, through workload identity federation | [WorkloadIdentityFederation](samples/WorkloadIdentityFederation) |
| Let Azure Data Factory ingest an awkward-sign-in API with no vendor secret in the factory | [DataFactory](samples/DataFactory) |
| Let a Power BI report reach a vendor feed with its own caller key, no vendor password in the report | [PowerBI](samples/PowerBI) |

**OAuth and other credential types**

| If you want to… | Example |
|---|---|
| Use OAuth client credentials end to end (cache, single-flight, refresh) | [OAuthKeycloak](samples/OAuthKeycloak) |
| Exchange a user's token for a per-user downstream token | [TokenExchange](samples/TokenExchange) |
| Mint a GitHub App JWT and exchange it for an installation token | [GitHubApp](samples/GitHubApp) |
| Call Google APIs with a service-account JWT assertion | [Google](samples/Google) |
| Present a client certificate on every connection to a cluster (mTLS) | [MutualTls](samples/MutualTls) |
| Combine OAuth with a client certificate on the token call and the API calls | [ADP](samples/ADP) |
| Sign each request with an HMAC signature built from configuration | [HmacSigning](samples/HmacSigning) |
| Log in to a vendor endpoint that returns a session token, per environment | [LoginExchange](samples/LoginExchange) |
| Log in to a vendor that sets a session cookie, and replay the cookie | [SessionCookie](samples/SessionCookie) |

**Caller policy and operations**

| If you want to… | Example |
|---|---|
| Authenticate callers with API keys kept as configuration | [CallerApiKey](samples/CallerApiKey) |
| Serve each caller from its own vendor account on one route | [PerCallerCredentials](samples/PerCallerCredentials) |
| Serve many customers' own vendor tenants from one backend, chosen per request | [SaaSConnector](samples/SaaSConnector) |
| Throttle, honour a vendor's `Retry-After`, open a circuit breaker and check credential health | [Operations](samples/Operations) |

**Extending**

| If you want to… | Example |
|---|---|
| Write your own credential type, tested with the shipped conformance suites | [CustomPlugin](samples/CustomPlugin) |
| Follow a vendor's pagination and return the merged pages, as your own pipeline feature | [Pagination](samples/Pagination) |

## Features

| | |
|---|---|
| **Credential types** | `StaticKey`, `Hmac` and `LoginExchange` in the core; `OAuthClientCredentials`, `TokenExchange` and `JwtAssertion` in `CredProx.Identity`; Azure `TokenCredential` (managed identity, service principal, workload identity) in `CredProx.Azure` |
| **Token cache** | Per credential, partition and configuration (per user for token exchange), with single-flight refresh, early refresh and negative caching |
| **Secrets** | `secret:` references checked at startup; Key Vault and other stores plug in as an `IConfiguration` provider |
| **Caller identity** | Short-lived Entra / OIDC tokens with role-based rules, or API keys; per-caller vendor accounts, budgets and fail-closed operation allow-lists |
| **Destinations** | Static or templated, with fail-closed allow-lists; client certificates and mTLS per cluster, reloaded live |
| **Streaming** | Server-sent-event responses from AI providers pass through unbuffered, and the scrubber checks each event as it arrives. Usage metering reads token counts from OpenAI and Anthropic streams. Request and response bodies stream through rented buffers, so memory does not grow with body size. Connection upgrades pass through: WebSocket and HTTP/2 extended CONNECT requests are forwarded with the request governance applied, and are refused with `403` while response scrubbing is on |
| **Operations** | Throttling that honours `Retry-After`, retries and circuit breakers, credential health probes with a timeout (`CredProx.Operations`) |
| **AI** | LLM token-usage metering for OpenAI- and Anthropic-shaped responses, behind the public `IUsageReader`, with per-caller model allow-lists and credential key pools (`CredProx.AI`) |
| **Safety nets** | Per-vendor and per-caller kill switch; response scrubbing; vendor errors normalised to problem documents; an audit log with redaction; `401 credprox.consent_required` when a user still has to consent |
| **Live reload** | Configuration changes apply without a restart; while a watched config file fails to load, CredProx keeps serving its last good state ([details](docs/production.md#10-a-bad-config-save--what-the-library-does)) |
| **Extensible** | Write your own credential type, caller authenticator or secret source against `CredProx.Abstractions`; `CredProx.Testing` ships the conformance suites the built-ins use; a community preset can package a vendor's fixed settings (the library ships none) |

## Vendors

Copy-paste configuration for [Microsoft Graph](docs/vendors/graph.md), [OpenAI](docs/vendors/openai.md),
[Google APIs](docs/vendors/google.md), [Salesforce](docs/vendors/salesforce.md),
[ServiceNow](docs/vendors/servicenow.md), [Workday](docs/vendors/workday.md),
[ADP](docs/vendors/adp.md), [GitHub Apps](docs/vendors/github-apps.md),
[Slack](docs/vendors/slack.md), [Stripe](docs/vendors/stripe.md) and
[Atlassian](docs/vendors/atlassian.md). Each guide covers the auth model, the secrets, the
scopes and the gotchas. CI binds each guide's main config block through the real startup
validation, so a misspelled key fails the build rather than your deploy.

## Packages

```bash
dotnet add package CredProx
dotnet add package CredProx.Identity   # OAuth vendors, or callers with Entra/OIDC tokens
```

| Package | NuGet | Use it for |
|---|---|---|
| `CredProx` | [![NuGet](https://img.shields.io/nuget/v/CredProx.svg)](https://www.nuget.org/packages/CredProx) | The core: proxy pipeline, token cache, secrets, caller API keys, `StaticKey`, `Hmac`, `LoginExchange`, audit. Every host needs it. |
| `CredProx.Identity` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Identity.svg)](https://www.nuget.org/packages/CredProx.Identity) | OAuth credential types, and callers that authenticate with Entra / OIDC tokens |
| `CredProx.Operations` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Operations.svg)](https://www.nuget.org/packages/CredProx.Operations) | Throttling, retries, circuit breakers, health probes |
| `CredProx.AI` | [![NuGet](https://img.shields.io/nuget/v/CredProx.AI.svg)](https://www.nuget.org/packages/CredProx.AI) | Token-usage metering, model allow-lists and credential key pools |
| `CredProx.Azure` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Azure.svg)](https://www.nuget.org/packages/CredProx.Azure) | Entra tokens through Azure identity (managed identity, service principal) |
| `CredProx.Abstractions` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Abstractions.svg)](https://www.nuget.org/packages/CredProx.Abstractions) | The public contracts, for writing your own extensions |
| `CredProx.Testing` | [![NuGet](https://img.shields.io/nuget/v/CredProx.Testing.svg)](https://www.nuget.org/packages/CredProx.Testing) | Fakes and conformance suites for testing an extension you wrote |

Each add-on registers with one chained call, for example `.AddIdentity()` after
`AddCredProx(...)`. Each package's README has its install line, its registration call and the
configuration it reads. All packages target .NET 10 and .NET 11.

## Documentation

The [documentation index](docs/README.md) lists every page.

**Get started**
- [Architecture](docs/architecture.md): the request path stage by stage, the token cache and
  the live-reload rules
- [Examples](samples/README.md) and [vendor guides](docs/vendors/README.md)

**Run in production**
- [Secure hosting guide](docs/secure-hosting.md): network isolation, egress control, host
  identity, protecting the probes, container hardening, and Azure Container Apps, AKS and
  Kubernetes setups
- [Production checklist](docs/production.md): hosting, secrets, startup validation, the kill
  switch, scrubbing and running several instances
- [Credential rotation](docs/operations/credential-rotation.md) and
  [metrics](docs/operations/metrics.md)
- [Benchmarks](docs/benchmarks.md): the measured cost per request and how regressions are caught

**Reference**
- [Configuration reference](docs/reference/configuration.md): every `CredProx` key, generated
  from the source and checked in CI
- [Error catalogue](docs/reference/errors.md): every `credprox.*` problem code, its status and
  the fix
- [Compatibility](docs/consumer-compatibility.md): supported host shapes; trimming and
  NativeAOT are not supported yet
- [Testing on Windows](docs/testing-on-windows.md): a hands-on checklist for running and
  hosting CredProx on Windows; CI also runs the test suites on Windows
- For AI tools: [llms.txt](llms.txt) and [llms-full.txt](llms-full.txt) (the user docs in one
  file); [AGENTS.md](AGENTS.md) for coding agents working on this repository

**Extend**
- [Extending CredProx](docs/extending.md): your own credential types, authenticators,
  secret sources and request and response shaping

**Project**
- [Changelog](CHANGELOG.md) and [upgrading](docs/upgrading.md)
- [Versioning and support](docs/release/versioning-and-support.md)
- [Contributing](CONTRIBUTING.md) and [code standards](docs/code-standards.md)

## Status

CredProx is pre-1.0 and actively developed. Breaking changes land only in minor versions, are
listed in the [CHANGELOG](CHANGELOG.md), and [docs/upgrading.md](docs/upgrading.md) walks
through the ones that need work on your side. APIs marked `[Experimental]`, including the
caller-authentication extension points, may still change before 1.0.

## Security

- Report vulnerabilities privately through GitHub's [private vulnerability reporting](https://github.com/GravLabs/cred-prox/security/advisories/new); see [SECURITY.md](SECURITY.md).
- Host CredProx by the [secure hosting guide](docs/secure-hosting.md): network isolation,
  egress control, host identity, protected probes and container hardening.
- Caller API keys must be high-entropy random values (128 bits or more). The caller registry
  stores them as unsalted SHA-256 hashes: a lookup index, not a password store.
- Audit records and logs carry credential **names**, never values.
- The caller's own `Authorization` and `Cookie` headers are not forwarded to vendors.
- Response scrubbing inspects text bodies, header values and trailer values. What it cannot
  inspect, and the fail-closed option that refuses those responses, is in
  [docs/production.md §11](docs/production.md#11-what-response-scrubbing-can-and-cannot-inspect).

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the build, the tests and
the coverage gates, and [docs/code-standards.md](docs/code-standards.md) the code and doc
rules. [docs/extending.md](docs/extending.md) is the place to start for a new credential type,
authenticator or secret source.

## License

[MIT](LICENSE)

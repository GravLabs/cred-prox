# CredProx examples

Each example is a small, runnable ASP.NET Core host: a short config-driven `Program.cs`, the
configuration, and a README in one shape — what it shows, when to use it, how to run it, the
expected output, the configuration and production notes. Vendor integrations are
configuration only, with no vendor-specific C#.

Every example has a `smoke.sh` (and a `smoke.ps1` for Windows PowerShell) that runs its offline
check from `tests/CredProx.SampleSmokes`,
with the vendor stood in locally: a `StubApi/` project, a `wiremock/` mapping set, nginx in a
compose file, or an in-process stub. Each README says how its host points at the stand-in.

**Start here:** [QuickStart](QuickStart/README.md) is the smallest host. For AI agents, read
AgentTokens, then AgentEgress and AiGateway. For OAuth vendors, read MicrosoftGraph or
OAuthKeycloak.

## AI agents and AI providers

| Example | Demonstrates | Needs |
|---|---|---|
| [AgentTokens](AgentTokens/README.md) | AI agents with no stored secret: the agent presents a short-lived Entra token; CredProx maps its client to a caller, admits only the operations its app roles name, refuses stale tokens and strips the bearer. Includes the Entra setup | Docker (local OIDC issuer and stub); an Entra tenant for a live run |
| [AgentEgress](AgentEgress/README.md) | An agent's tool calls (MCP shape): per-agent caller keys, allow-lists as tool boundaries, one shared cached Salesforce session, and the echoed token scrubbed | Nothing (stub project) |
| [AiGateway](AiGateway/README.md) | An AI provider gateway: caller keys in, provider key injected, per-caller allow-lists and budgets, cluster throttling, audit, and unbuffered SSE streaming with the echoed key redacted inside the stream | Nothing (stub project) |
| [OpenAI](OpenAI/README.md) | OpenAI direct with a static key: bearer injection, per-caller operations and token metering | Nothing (stub project) |
| [AzureOpenAI](AzureOpenAI/README.md) | Azure OpenAI with no API key: a short-lived Entra token out, per-caller deployment allow-lists, per-caller token metering | Nothing (stub project); your resource and an inference role for a live run |
| [FoundryLocalGateway](FoundryLocalGateway/README.md) | A gateway in front of a local Foundry Local model, which authenticates nothing: caller keys, per-caller allow-lists, and token metering for JSON and streamed responses | Nothing (stub project), or Foundry Local on 127.0.0.1:5273 |
| [FoundryLocalCloud](FoundryLocalCloud/README.md) | A local model and a cloud (Anthropic) model behind one front: routes and allow-lists decide who reaches which, with no failover; each route meters its own usage format | Nothing (stub project) |
| [FoundryLocalAgent](FoundryLocalAgent/README.md) | The AgentTokens pattern on a local model: an agent loop with its own Entra caller token, its tools behind the same gate, and a thinking model's output handled as normal | Nothing (stub project, issuer included) |

## Microsoft and Azure

| Example | Demonstrates | Needs |
|---|---|---|
| [MicrosoftGraph](MicrosoftGraph/README.md) | Entra client credentials in config **and** secretless `TokenCredential`, chosen by config; Key Vault as the secret source | An Entra app (and Azure for managed identity); Docker for the offline check |
| [AzureContainerApps](AzureContainerApps/README.md) | A Container Apps deployment: the managed identity reads Key Vault for the caller-key hash and the vendor key, nothing secret on disk; internal ingress, health probes, scrubbed vendor echo | Nothing (stub project); Azure for the live run |
| [WorkloadIdentityFederation](WorkloadIdentityFederation/README.md) | CredProx outside Azure with no secret: a GitHub Actions or AKS platform token exchanged for an Entra token; bad platform tokens fail closed with `502`. Ships the live-demo workflow and setup script | Nothing (stub projects); an Entra app and storage account for the live demo |
| [DataFactory](DataFactory/README.md) | Azure Data Factory calls CredProx with its own managed identity and holds no vendor secret; CredProx does a form login for one API and OAuth plus a client certificate for another. Ships a deploy kit | Docker (local issuer, WireMock, nginx mTLS) |
| [PowerBI](PowerBI/README.md) | A Power Query report pages a vendor feed with its own caller key (header or query parameter); CredProx logs in to the vendor once and reuses the session | Docker (WireMock) |

## OAuth and other credential types

| Example | Demonstrates | Needs |
|---|---|---|
| [OAuthKeycloak](OAuthKeycloak/README.md) | `OAuthClientCredentials` end to end: cache, single-flight, refresh on 401 | Docker (Keycloak) |
| [TokenExchange](TokenExchange/README.md) | RFC 8693 token exchange against Keycloak: the inbound user token is validated and exchanged per user for a downstream token; a forged token gets `401` | Docker (Keycloak) |
| [GitHubApp](GitHubApp/README.md) | `JwtAssertion` in `BearerExchange` mode: app JWT, then installation token, then GitHub REST, all in config | Nothing (stub project); a GitHub App for a live run |
| [Google](Google/README.md) | `JwtAssertion` as a service-account JWT bearer grant, with the scope inside the signed claims | Nothing (stub project) |
| [MutualTls](MutualTls/README.md) | A client certificate per cluster, with live rotation | Docker (nginx), or nothing for the public BadSSL variant |
| [ADP](ADP/README.md) | OAuth client credentials plus one mTLS connection on both the token call and the API calls; certificate from Key Vault with live rotation | Docker (nginx mTLS, WireMock, Key Vault stub) |
| [HmacSigning](HmacSigning/README.md) | `Hmac` request signing from a configured canonical string; a body over the buffering cap gets `413` | Nothing |
| [LoginExchange](LoginExchange/README.md) | A login endpoint that returns a session token, with per-environment partitions and a partition allow-list | Docker (WireMock) |
| [SessionCookie](SessionCookie/README.md) | A form login that sets a cookie, replayed on every call; per-environment accounts, refresh through server-side expiry, vendor 404 normalised to `problem+json` | Nothing (stub project) |

## Caller policy and operations

| Example | Demonstrates | Needs |
|---|---|---|
| [QuickStart](QuickStart/README.md) | The smallest host: a `StaticKey` added to calls to a public echo service | Nothing |
| [CallerApiKey](CallerApiKey/README.md) | Caller API keys as config: hashed store, the same `401` for a missing or wrong key, key stripped before forwarding | Docker (WireMock) |
| [PerCallerCredentials](PerCallerCredentials/README.md) | One route and one credential, each caller served from its own vendor account; per-caller operation allow-lists; audit | Docker (Keycloak) |
| [SaaSConnector](SaaSConnector/README.md) | One backend for many customers' vendor tenants: a per-request customer header picks the instance and OAuth client; unlisted customers get `400`; onboarding and offboarding are config reloads | Nothing (stub project) |
| [Operations](Operations/README.md) | Throttling under load, a vendor's `429` and `Retry-After`, a circuit breaker that answers `503`, credential health checks | Docker (WireMock) |

## Extending

| Example | Demonstrates | Needs |
|---|---|---|
| [CustomPlugin](CustomPlugin/README.md) | A custom credential type in about fifty lines, registered explicitly and passing the `CredProx.Testing` conformance suites | Nothing (stub project) |
| [Pagination](Pagination/README.md) | An example `IPipelineFeature` that follows `Link: rel="next"` and merges the pages, with the credential on every page, same-origin links only and page and byte caps; plus a small `IRequestFeature` and `IResponseFeature` | Nothing (stub project) |

The library ships **no built-in vendor presets**: every vendor above is plain config. A
community preset (`CredProx:Presets` or a custom `IPresetSource`) can package a sample's fixed
settings for reuse; see [CONTRIBUTING.md](../CONTRIBUTING.md).

## Docker

Most compose files run stock published images against volumes inside the sample folder, so
they work from a copy of that folder alone. OAuthKeycloak, PerCallerCredentials and
TokenExchange build their own proxy and stand-in images with `docker compose up --build` from
`context: ../..`, so they need a clone of the repository.

## Before you build: pack the packages

The examples consume CredProx **as NuGet packages**, so a packaging mistake shows up here. They
restore from the local feed `artifacts/packages` through `samples/nuget.config`. Pack every
package from the repository root first:

```bash
for p in src/*/; do dotnet pack "$p" -c Release -o artifacts/packages; done
```

To run one example against the **published** packages instead, copy its folder out of the
repository and make two edits to its `.csproj`: give the CredProx `PackageReference` an
explicit `Version` (inside the repository versions come from `Directory.Packages.props`, and
a version-less reference fails restore with `NU1015`), and set
`<ImplicitUsings>enable</ImplicitUsings>` (inside the repository `Directory.Build.props`
supplies it). Then restore from nuget.org.

## No real secrets, ever

Examples read secrets from environment variables or user secrets and fail at startup naming
the missing value. The demo values that do appear (QuickStart's static key, OAuthKeycloak's
container-local client, ADP's WireMock stubs) are throwaway: on each documented offline path
they only reach local stubs, and where a shipped `appsettings.json` names a real vendor, the
offline path points the host at the stub.

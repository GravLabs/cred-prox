# CredProx.Azure

The Azure add-on for [CredProx](https://github.com/GravLabs/cred-prox), the outbound
credential broker for .NET built on YARP. Install it when CredProx should call an API with an
Entra (Azure AD) token obtained from an Azure SDK `TokenCredential`, such as a managed
identity, workload identity or `DefaultAzureCredential`, so there is no stored secret at all.

It adds one credential type, `TokenCredential`. It contains no Key Vault code: to keep other
secrets in Key Vault, use the Azure configuration provider on the host (see below).

## Install

```bash
dotnet add package CredProx.Azure
dotnet add package Azure.Identity   # for DefaultAzureCredential or ManagedIdentityCredential
```

Targets `net10.0` and `net11.0`.

## Register

```csharp
using Azure.Identity;

builder.Services.AddCredProx(builder.Configuration)
    .AddAzure(new DefaultAzureCredential());
```

```jsonc
{
  "CredProx": {
    "Credentials": {
      "graph": {
        "Type": "TokenCredential",
        "Scope": "https://graph.microsoft.com/.default"
      }
    }
  }
}
```

A route that names `"CredProx.Credential": "graph"` in its metadata is forwarded with
`Authorization: Bearer <token>`.

## Configuration

| Key under `CredProx:Credentials:<name>` | Default | Meaning |
|---|---|---|
| `Type` | | `TokenCredential` |
| `Scope` | required | the scope requested from the token credential |
| `TokenTypeName` | `Bearer` | the scheme on the `Authorization` header |

Tokens are cached until their `ExpiresOn`, capped at 24 hours from the fetch with one warning
per credential when the cap applies: the same token-lifetime rule every CredProx token
provider follows. See the
[configuration reference](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/configuration.md).

## Keeping secrets in Azure Key Vault

`secret:` references resolve against the host's configuration, so the standard Azure Key Vault
configuration provider, added before `AddCredProx`, keeps vendor secrets out of configuration
files (package `Azure.Extensions.AspNetCore.Configuration.Secrets`):

```csharp
builder.Configuration.AddAzureKeyVault(
    new Uri(builder.Configuration["KeyVault:Uri"]!), new DefaultAzureCredential(),
    new AzureKeyVaultConfigurationOptions { ReloadInterval = TimeSpan.FromSeconds(30) });
```

Two things to plan for:

- **Rotation takes effect at the next token mint, not the next reload.** A rotated signing
  secret is read when the exchanged access token next refreshes, at about
  `lifetime × TokenCacheOptions.RefreshFraction` (default `0.8`). With a one-hour token that
  is roughly 47 minutes, whatever the reload interval.
- **Every vault secret name becomes a configuration key** visible to every configuration
  consumer, not only CredProx.

Azure's own transports (the `Azure.Identity` token fetch, a Key Vault `SecretClient`) do not
pass through CredProx's redirect refusal; where cross-host redirects must stay refused, give
them an HTTP handler with `AllowAutoRedirect = false`.

## Documentation

- [`MicrosoftGraph`](https://github.com/GravLabs/cred-prox/tree/main/samples/MicrosoftGraph),
  [`AzureContainerApps`](https://github.com/GravLabs/cred-prox/tree/main/samples/AzureContainerApps)
  and [`WorkloadIdentityFederation`](https://github.com/GravLabs/cred-prox/tree/main/samples/WorkloadIdentityFederation)
  samples
- [Secure hosting guide](https://github.com/GravLabs/cred-prox/blob/main/docs/secure-hosting.md),
  with notes for Azure Container Apps and AKS
- [Credential rotation](https://github.com/GravLabs/cred-prox/blob/main/docs/operations/credential-rotation.md)
- [Configuration reference](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/configuration.md)

## License

MIT. See [LICENSE](https://github.com/GravLabs/cred-prox/blob/main/LICENSE).

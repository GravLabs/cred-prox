# Microsoft Graph (Entra ID)

| | |
|---|---|
| **Auth model** | Entra ID OAuth 2.0 client credentials per tenant; Graph then takes the bearer token. Application permissions require admin consent |
| **CredProx credential** | `OAuthClientCredentials` with `ClientAuthentication: BasicHeader` — **or** secretless `TokenCredential` (ambient Azure identity) |
| **Sample** | [`samples/MicrosoftGraph`](../../samples/MicrosoftGraph/README.md) — both variants, plus Key Vault as the secret source |
| **Verification** | Endpoint form, `.default` scope and Basic client auth verified in the MicrosoftGraph sample (`appsettings.OAuth.json` / `appsettings.ManagedIdentity.json`); the Entra token path and Key Vault as the secret source have been validated against a live tenant |

## CredProx config

Client-credentials variant (works anywhere; needs a tenant + app secret):

```json credprox-snippet
{
  "CredProx": {
    "Destinations": {
      "graph": { "Template": "https://graph.microsoft.com" }
    },
    "Credentials": {
      "graph": {
        "Type": "OAuthClientCredentials",
        "TokenEndpoint": "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token",
        "ClientId": "<your-app-client-id>",
        "ClientAuthentication": "BasicHeader",
        "ClientSecret": "secret:graph-client-secret",
        "Scope": "https://graph.microsoft.com/.default"
      }
    },
    "Secrets": {
      "graph-client-secret": ""
    }
  },
  "ReverseProxy": {
    "Routes": {
      "graph": {
        "ClusterId": "graph",
        "Match": { "Path": "/graph/{**catch-all}" },
        "Transforms": [
          { "PathRemovePrefix": "/graph" }
        ],
        "Metadata": {
          "CredProx.Destination": "graph",
          "CredProx.Credential": "graph"
        }
      }
    },
    "Clusters": {
      "graph": {
        "Destinations": {
          "graph": { "Address": "https://graph.microsoft.com/" }
        }
      }
    }
  }
}
```

Running on Azure (App Service, Container Apps, VM…), the credential can be
**secretless** — verified in the MicrosoftGraph sample's [`appsettings.ManagedIdentity.json`](../../samples/MicrosoftGraph/appsettings.ManagedIdentity.json):

```jsonc
"Credentials": {
  "graph": {
    "Type": "TokenCredential",
    "Scope": "https://graph.microsoft.com/.default"
  }
}
```

No client secret, no token endpoint — `TokenCredential` takes the ambient Azure
identity. It declares only its own keys: CredProx refuses unknown keys per credential
type, so the two variants' credential blocks cannot be layered (the [MicrosoftGraph README](../../samples/MicrosoftGraph/README.md)).

## Required secrets

| Secret | Holds |
|---|---|
| `graph-client-secret` | the app registration's client secret (client-credentials variant only — the managed-identity variant needs no secret) |

## Scopes and audiences

- `https://graph.microsoft.com/.default` requests the app's **configured** permissions
  (verified in the MicrosoftGraph sample); which permissions those are is decided in the app
  registration, and they need admin consent (see Gotchas).

## Gotchas

- **Two hosts, one config:** the token endpoint is `login.microsoftonline.com/<tenant-id>`
  while the API host is `graph.microsoft.com` — both appear in the block (verified in
  the MicrosoftGraph sample: its OAuth config names both, the login host at
  `TokenEndpoint` and Graph at `Scope`).
- Sovereign clouds (US Gov, China…) use different login/API hosts — **UNVERIFIED:**
  confirm against vendor docs and change both.
- **Admin consent:** app permissions must be consented by an admin before tokens
  carry them; a missing consent surfaces as token/API refusals, not config errors.
- **Rotate the client secret through Key Vault** with an explicit reload interval; see
  [Credential rotation](../operations/credential-rotation.md).

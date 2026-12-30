# CredProx.Identity

The identity add-on for [CredProx](https://github.com/GravLabs/cred-prox), the outbound
credential broker for .NET built on YARP. Install it when CredProx should obtain OAuth tokens
for an API (client credentials, token exchange or a signed JWT assertion), or when your
callers, such as AI agents, should authenticate to CredProx with short-lived Entra / OIDC
access tokens instead of stored API keys.

## Install

```bash
dotnet add package CredProx.Identity
```

Targets `net10.0` and `net11.0`.

## Register

```csharp
builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity();
```

```jsonc
{
  "CredProx": {
    "Credentials": {
      "graph": {
        "Type": "OAuthClientCredentials",
        "TokenEndpoint": "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token",
        "ClientId": "<app-client-id>",
        "ClientSecret": "secret:graph-client-secret",
        "Scope": "https://graph.microsoft.com/.default"
      }
    },
    "CallerToken": {
      "Authority": "https://login.microsoftonline.com/<tenant-id>/v2.0",
      "Audience": "<credprox-api-client-id>",
      "MaxTokenAge": "00:15:00"
    },
    "Callers": {
      "doc-reader": {
        "TokenClientIds": [ "<agent-app-client-id>" ],
        "Operations": [ { "Route": "graph", "Methods": [ "GET" ], "Paths": [ "/graph/**" ], "Name": "graph-read" } ]
      }
    }
  }
}
```

The caller-token scheme is registered only when `CredProx:CallerToken` is configured; a host
that only needs the OAuth credential types registers no authentication scheme. To use your
own handler under the caller-token scheme, pass it to `.AddIdentity(registerScheme: auth => ...)`.
In the example above, the agent's token must carry the `graph-read` app role to reach the
`graph` route.

## Configuration

| Configuration | What it configures |
|---|---|
| `CredProx:Credentials:<name>` with `Type: OAuthClientCredentials` | OAuth 2.0 client credentials, the client authenticating with a Basic header or form post |
| `CredProx:Credentials:<name>` with `Type: TokenExchange` | RFC 8693 token exchange, validating the caller's inbound token first |
| `CredProx:Credentials:<name>` with `Type: JwtAssertion` | a signed JWT assertion exchanged for a token (GitHub Apps, Google service accounts) |
| `CredProx:CallerToken` | caller-token validation: `Authority`, `Audience`, `RequireHttpsMetadata`, `MaxTokenAge`, `ClientClaimNames`, `ScopeClaimNames` |
| `CredProx:Callers:<id>:TokenClientIds` | maps a token's client id to a caller; the token gets exactly the named `Operations` its app roles (or scopes) name |

**Token lifetime.** All three credential types follow one rule for the lifetime a token
response states: no lifetime, `0` or an empty string uses `DefaultLifetime` (one hour by
default, with one warning per credential for `0` or empty); a negative, non-finite or
non-numeric value rejects the response; a lifetime over 24 hours is capped at 24 hours with
one warning. `ExpiresInField` renames the field, and `JwtAssertion` reads `ExpiresAtField`
first when set.

**JwtAssertion signing options.** `SigningCertificatePassword` (a `secret:` reference or
a literal) unlocks a password-protected PKCS #12 `SigningCertificate`; it is valid only
with `SigningCertificate` and never appears in logs or errors. `KeyId` is sent as the
assertion header's `kid` with either `SigningKey` or `SigningCertificate`; with a
certificate, `x5t` and `x5t#S256` are still sent alongside it. Set `KeyId` to the id the
identity provider registered for the key when it picks the verification key by `kid` from
a JWKS with several keys.

Every key and default is in the
[configuration reference](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/configuration.md).

## Documentation

- [`AgentTokens`](https://github.com/GravLabs/cred-prox/tree/main/samples/AgentTokens),
  [`TokenExchange`](https://github.com/GravLabs/cred-prox/tree/main/samples/TokenExchange),
  [`GitHubApp`](https://github.com/GravLabs/cred-prox/tree/main/samples/GitHubApp) and
  [`OAuthKeycloak`](https://github.com/GravLabs/cred-prox/tree/main/samples/OAuthKeycloak)
  samples
- [Vendor guides](https://github.com/GravLabs/cred-prox/blob/main/docs/vendors/README.md)
- [Secure hosting guide](https://github.com/GravLabs/cred-prox/blob/main/docs/secure-hosting.md)
- [Error codes](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/errors.md)

## License

MIT. See [LICENSE](https://github.com/GravLabs/cred-prox/blob/main/LICENSE).

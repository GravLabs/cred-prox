# CredProx.Abstractions

The plugin contracts for [CredProx](https://github.com/GravLabs/cred-prox), the outbound
credential broker for .NET built on YARP. Reference this package when you write a credential
type, secret source, caller authenticator or pipeline feature for CredProx; an application
host installs `CredProx` instead, which brings these contracts with it.

The package holds interfaces and their data types only, with no implementation and no
dependency beyond the ASP.NET Core shared framework.

## Install

```bash
dotnet add package CredProx.Abstractions
```

Targets `net10.0` and `net11.0`.

## Register

This package registers nothing. You implement a contract here and the host registers it
with the calls in `CredProx`, for example a new credential type:

```csharp
// Your plugin: implements ICredentialProvider<VendorSessionOptions> from this package.
builder.Services.AddCredProx(builder.Configuration)
    .WithCredentialType<VendorSessionProvider, VendorSessionOptions>("VendorSession");
```

## What you can implement

| Contract | You provide |
|---|---|
| `ICredentialProvider<TOptions>` | a credential type: how to obtain and attach a credential for a configured entry |
| `ISecretSource` | a secret store that `secret:` references resolve against |
| `ICallerAuthenticator`, `ICallerRegistryValidator`, `ICallerStore` | inbound caller authentication and checks over the caller registry |
| `IPartitionSource` | per-tenant or per-environment credential partitioning |
| `IAuditSink` | where credential-use audit records go |
| `IPipelineFeature`, `IRequestFeature`, `IResponseFeature`, `IConnectionFeature` | behaviour on each proxied request at a declared `Stage` |
| `ITokenCache` | a token cache backing, for example a distributed one |
| `ICredentialHealthProbe` | a vendor-specific credential health check |

A provider can signal a precise outcome with the sealed exceptions:
`InboundTokenRejectedException` becomes `401 credprox.inbound_token_invalid`,
`ConsentRequiredException(authorizeUrl)` becomes `401 credprox.consent_required` with the URL
in the problem's `authorize_url` member, and `CredentialRefusalException(statusCode,
problemCode, title, retryAfter)` becomes exactly the status, `credprox.*` code and
`Retry-After` it carries — validated: a status outside 4xx/5xx or a code outside the
shipped shape falls back to the generic response. Any other failure is
`502 credprox.credential_unavailable`.

## Configuration

This package reads no configuration. A credential type's options bind from its entry under
`CredProx:Credentials:<name>`, selected by `Type`; see the
[configuration reference](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/configuration.md).

## Documentation

- [Extending CredProx](https://github.com/GravLabs/cred-prox/blob/main/docs/extending.md)
- [`CustomPlugin` sample](https://github.com/GravLabs/cred-prox/tree/main/samples/CustomPlugin):
  a complete credential type, registered and tested with the `CredProx.Testing` conformance
  suites
- [Error codes](https://github.com/GravLabs/cred-prox/blob/main/docs/reference/errors.md)

The contracts are versioned with the library and stable within a minor version (`0.x.*`);
APIs marked `[Experimental]` may change before 1.0.

## License

MIT. See [LICENSE](https://github.com/GravLabs/cred-prox/blob/main/LICENSE).

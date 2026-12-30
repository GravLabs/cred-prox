# Vendor guides

Each page shows how to connect CredProx to one vendor. It gives the vendor's
authentication model, the CredProx credential type that matches it, one complete
configuration block, the secrets it needs, the scopes and audiences, and the known
pitfalls.

The configuration blocks use `secret:` references only, and placeholders for
tenant-specific values are written `<like-this>`. CredProx ships no built-in vendor
presets. If you want a vendor's fixed values as reusable configuration, package them as
a preset (`CredProx:Presets` or `IPresetSource`; see [Extending](../extending.md)).

Every block is tested: the build extracts each `json credprox-snippet` block from these
pages and runs it through CredProx's startup validation, so a block with an unknown or
misspelled key fails the build.

| Vendor | Auth model | CredProx type | Sample | How the facts are checked |
|---|---|---|---|---|
| [Microsoft Graph](graph.md) | Entra client credentials or managed identity | `OAuthClientCredentials` / `TokenCredential` | [`samples/MicrosoftGraph`](../../samples/MicrosoftGraph/README.md) | sample-verified; validated against a live tenant |
| [ADP](adp.md) | client credentials + mTLS on both hops | `OAuthClientCredentials` + `Connections` | [`samples/ADP`](../../samples/ADP/README.md) | endpoints sample-verified; portal facts UNVERIFIED |
| [Workday](workday.md) | JWT Bearer Grant (RFC 7523) to a tenant API client; PKCE is the user flow | `JwtAssertion` + `JwtBearerGrant` | — | grant type reported from Workday docs; endpoint and scopes UNVERIFIED |
| [Salesforce](salesforce.md) | Connected App OAuth 2.0 | `OAuthClientCredentials` (`FormPost`) | [`samples/AgentEgress`](../../samples/AgentEgress/README.md) | org metadata cited; flow enablement UNVERIFIED |
| [ServiceNow](servicenow.md) | per-instance OAuth 2.0 API client (client credentials) | `OAuthClientCredentials` | — | endpoint and grant cited; enablement property reported; scopes and lifetimes UNVERIFIED |
| [GitHub Apps](github-apps.md) | app JWT → installation token | `JwtAssertion` + `BearerExchange` | [`samples/GitHubApp`](../../samples/GitHubApp/README.md) | sample-verified; vendor docs cited |
| [OpenAI](openai.md) | API key as bearer | `StaticKey` | [`samples/OpenAI`](../../samples/OpenAI/README.md) | vendor docs cited; sample-verified; validated live |
| [Slack](slack.md) | bot token (`xoxb-…`) as bearer | `StaticKey` | — | vendor docs cited; credential shape sample-verified |
| [Stripe](stripe.md) | secret or restricted API key (Basic or bearer) | `StaticKey` | — | vendor docs cited; credential shape sample-verified |
| [Atlassian](atlassian.md) | Basic with email + API token | `StaticKey` (pre-encoded pair) | — | vendor docs cited |
| [Google APIs](google.md) | service-account JWT → OAuth token | `JwtAssertion` + `JwtBearerGrant` + `ScopeInAssertion` | [`samples/Google`](../../samples/Google/README.md) | vendor docs cited; claim placement tested offline; validated live |

**How the facts are checked.** A fact is *sample-verified* when a sample or test in this
repository proves it. It is *cited* when a link to the vendor's public documentation is
given. *Validated live* means the configuration has been run against the real vendor
(see [Live testing](../live-testing.md)). Anything else is marked **UNVERIFIED** and
says to confirm it against the vendor's documentation. Vendor documentation changes;
check the linked pages before you rely on a detail.

using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>How the signed assertion is exchanged for an access token.</summary>
[Experimental("CREDPROX001")]
public enum JwtAssertionExchange
{
    /// <summary>
    /// OAuth <c>client_assertion</c>:
    /// <c>grant_type=client_credentials</c> plus <c>client_assertion_type</c> and
    /// <c>client_assertion</c> form fields.
    /// </summary>
    ClientAssertion,

    /// <summary>
    /// JWT bearer grant:
    /// <c>grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer</c> plus the
    /// <c>assertion</c> form field.
    /// </summary>
    JwtBearerGrant,

    /// <summary>
    /// Assertion as <c>Authorization: Bearer</c> against the endpoint (GitHub App style:
    /// the app JWT calls <c>/app/installations/{id}/access_tokens</c>).
    /// </summary>
    BearerExchange,
}

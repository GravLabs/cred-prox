using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// How an OAuth client authenticates to the token endpoint: request body or Basic header.
/// </summary>
[Experimental("CREDPROX001")]
public enum OAuthClientAuthentication
{
    /// <summary>HTTP Basic with <c>client_id:client_secret</c>; the body carries no client credentials.</summary>
    BasicHeader,

    /// <summary><c>client_id</c> and <c>client_secret</c> as form-body parameters.</summary>
    FormPost,
}

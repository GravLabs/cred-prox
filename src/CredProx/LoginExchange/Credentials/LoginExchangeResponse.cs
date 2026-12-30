using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Where the login exchange reads the token from the login response: raw body, JSON path
/// response header, or cookie.
/// </summary>
[Experimental("CREDPROX001")]
public enum LoginExchangeResponse
{
    /// <summary>The whole response body is the token.</summary>
    RawBody,

    /// <summary>A string property path (dot-separated) in the JSON response body.</summary>
    JsonPath,

    /// <summary>A response header named by <see cref="LoginExchangeOptions.ResponseField"/>.</summary>
    Header,

    /// <summary>A cookie named by <see cref="LoginExchangeOptions.ResponseField"/> from Set-Cookie.</summary>
    Cookie,
}

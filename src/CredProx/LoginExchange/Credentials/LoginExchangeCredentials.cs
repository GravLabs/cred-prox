using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// User and password pair for the login exchange; each value may be a template
/// (<c>{partition}</c>, <c>{secret:...}</c>) or a literal.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class LoginExchangeCredentials
{
    /// <summary>The user name template or literal.</summary>
    public string? User { get; set; }

    /// <summary>The password template or literal.</summary>
    public string? Password { get; set; }
}

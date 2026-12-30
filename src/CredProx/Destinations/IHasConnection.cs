using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Implemented by credential options that reference a named connection
/// (<c>"Connection": "adp"</c>) whose client certificate the token call uses.
/// </summary>
[Experimental("CREDPROX001")]
public interface IHasConnection
{
    /// <summary>The referenced <c>CredProx:Connections</c> name, or <see langword="null"/>.</summary>
    string? Connection { get; }
}

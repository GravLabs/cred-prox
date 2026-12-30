using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>Signature encodings.</summary>
[Experimental("CREDPROX001")]
public enum HmacSignatureEncoding
{
    /// <summary>Lowercase hex.</summary>
    HexLower,

    /// <summary>Uppercase hex.</summary>
    HexUpper,

    /// <summary>Standard base64.</summary>
    Base64,
}

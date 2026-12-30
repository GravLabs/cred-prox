using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>HMAC algorithms; the algorithm is configurable per credential.</summary>
[Experimental("CREDPROX001")]
public enum HmacAlgorithm
{
    /// <summary>HMAC-SHA256.</summary>
    SHA256,

    /// <summary>HMAC-SHA384.</summary>
    SHA384,

    /// <summary>HMAC-SHA512.</summary>
    SHA512,
}

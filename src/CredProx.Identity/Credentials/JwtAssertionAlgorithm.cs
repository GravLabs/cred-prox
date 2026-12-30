using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>Assertion signing algorithms: RS256, ES256 and PS256.</summary>
[Experimental("CREDPROX001")]
public enum JwtAssertionAlgorithm
{
    /// <summary>RSASSA-PKCS1-v1_5 with SHA-256.</summary>
    RS256,

    /// <summary>ECDSA with P-256 and SHA-256.</summary>
    ES256,

    /// <summary>RSASSA-PSS with SHA-256.</summary>
    PS256,
}

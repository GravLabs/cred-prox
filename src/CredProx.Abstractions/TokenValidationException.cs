using System.Diagnostics.CodeAnalysis;

namespace CredProx.Abstractions;

/// <summary>
/// Thrown when a fetched credential response is rejected as malformed — a body that does
/// not parse or lacks a required value, a control character in a required value, a body
/// that is only whitespace. The type classifies the failure; the token cache negatively
/// caches it like any other fetch failure, so a misbehaving endpoint is not called again
/// on every request.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class TokenValidationException(string message, Exception? inner = null)
    : InvalidOperationException(message, inner);
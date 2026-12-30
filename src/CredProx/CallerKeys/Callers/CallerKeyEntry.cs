namespace CredProx;

/// <summary>
/// One committed key entry: who it belongs to and its constant-time comparison material.
/// The presented key value never appears here — only its stored hash.
/// </summary>
internal sealed record CallerKeyEntry(string CallerId, string KeyId, byte[] Hash, DateTimeOffset? ExpiresAt);

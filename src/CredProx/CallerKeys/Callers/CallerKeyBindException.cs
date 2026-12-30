namespace CredProx;

/// <summary>
/// A caller key that cannot be bound: a missing KeyId or KeyHash, an unparseable expiry, or
/// a KeyHash secret that does not resolve to a usable hash. The message names the caller and
/// the key id only, never the hash, the secret or a source exception's message, so a refused
/// rebind can log it for the operator.
/// </summary>
internal sealed class CallerKeyBindException : InvalidOperationException
{
    public CallerKeyBindException(string message)
        : base(message)
    {
    }

    public CallerKeyBindException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

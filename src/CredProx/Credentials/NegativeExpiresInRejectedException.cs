namespace CredProx;

/// <summary>
/// Signals a token response rejected for a negative <c>expires_in</c>. Flows through the
/// same IdP-failure path as any unusable response (<c>credprox.credential_unavailable</c>,
/// nothing cached); kept distinct only so the malformed-body re-wrap does not erase the
/// field name from the warning. Thrown by every provider that parses a vendor
/// <c>expires_in</c> from a response body.
/// </summary>
internal sealed class NegativeExpiresInRejectedException : InvalidOperationException
{
    public NegativeExpiresInRejectedException(string message)
        : base(message)
    {
    }
}

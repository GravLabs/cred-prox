namespace CredProx;

/// <summary>
/// Signals a token response rejected for a non-finite, thousands-grouped or otherwise
/// non-numeric <c>expires_in</c>. Same IdP-failure path as
/// <see cref="NegativeExpiresInRejectedException"/>: credential_unavailable, nothing cached,
/// and the message names the field and credential id, never the value or the token.
/// </summary>
internal sealed class InvalidExpiresInRejectedException : InvalidOperationException
{
    public InvalidExpiresInRejectedException(string message)
        : base(message)
    {
    }
}

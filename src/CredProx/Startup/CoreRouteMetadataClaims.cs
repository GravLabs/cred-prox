namespace CredProx;

/// <summary>The core claims its own route metadata keys.</summary>
internal sealed class CoreRouteMetadataClaims : IRouteMetadataClaims
{
    public IReadOnlySet<string> ClaimedKeys { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        CredProxMetadata.Credential,
        CredProxMetadata.Destination,
        CredProxMetadata.Connection,
        CredProxMetadata.Caller,
        CredProxMetadata.CallerHeaderStrip,
        CredProxMetadata.ErrorNormalisation,
    };
}
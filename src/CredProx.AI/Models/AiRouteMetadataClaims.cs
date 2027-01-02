namespace CredProx;

/// <summary>The AI package claims its own route metadata keys.</summary>
internal sealed class AiRouteMetadataClaims : IRouteMetadataClaims
{
    public IReadOnlySet<string> ClaimedKeys { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        "CredProx.AI.Usage",
        ModelAllowListFeature.ModelsRouteMetadata,
    };
}
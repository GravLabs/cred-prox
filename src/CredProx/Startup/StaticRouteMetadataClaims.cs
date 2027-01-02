namespace CredProx;

/// <summary>A fixed set of claimed keys, the shape every registration uses.</summary>
internal sealed record StaticRouteMetadataClaims : IRouteMetadataClaims
{
    public StaticRouteMetadataClaims(params string[] keys) =>
        ClaimedKeys = new HashSet<string>(keys, StringComparer.Ordinal);

    public IReadOnlySet<string> ClaimedKeys { get; }
}
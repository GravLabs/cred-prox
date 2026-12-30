using Yarp.ReverseProxy.Configuration;

namespace CredProx;

/// <summary>
/// The route and cluster metadata reference checks shared by the startup gate and the
/// reload-time validator. Only the lookups differ between the two: startup asks the bound
/// registries, a reload also accepts what the incoming configuration declares.
/// </summary>
internal static class ProxyMetadataRules
{
    /// <summary>
    /// Checks a route's <c>CredProx.Credential</c> and <c>CredProx.Destination</c>
    /// references. <paramref name="credential"/> answers whether the credential is known
    /// and, when it is, the connection it references (<see langword="null"/> for none).
    /// </summary>
    public static void CheckRoute(
        RouteConfig route,
        Func<string, (bool Known, string? ConnectionName)> credential,
        Func<string, bool> destinationExists,
        Func<string, bool> connectionExists,
        Action<string> error)
    {
        var metadata = route.Metadata;
        if (metadata is null)
        {
            return;
        }

        if (metadata.TryGetValue(CredProxMetadata.Credential, out var credentialName)
            && !string.IsNullOrEmpty(credentialName))
        {
            var (known, connectionName) = credential(credentialName);
            if (!known)
            {
                error(
                    $"Route '{route.RouteId}' references unknown credential '{credentialName}' in {CredProxMetadata.Credential}.");
            }
            else if (connectionName is not null && !connectionExists(connectionName))
            {
                error(
                    $"The credential '{credentialName}' references unknown connection '{connectionName}' in its Connection option.");
            }
        }

        if (metadata.TryGetValue(CredProxMetadata.Destination, out var destinationName)
            && !string.IsNullOrEmpty(destinationName)
            && !destinationExists(destinationName))
        {
            error(
                $"Route '{route.RouteId}' references unknown destination '{destinationName}' in {CredProxMetadata.Destination}.");
        }
    }

    /// <summary>Checks a cluster's <c>CredProx.Connection</c> reference.</summary>
    public static void CheckCluster(
        ClusterConfig cluster,
        Func<string, bool> connectionExists,
        Action<string> error)
    {
        if (cluster.Metadata is { } metadata
            && metadata.TryGetValue(CredProxMetadata.Connection, out var connectionName)
            && !string.IsNullOrEmpty(connectionName)
            && !connectionExists(connectionName))
        {
            error(
                $"Cluster '{cluster.ClusterId}' references unknown connection '{connectionName}' in {CredProxMetadata.Connection}.");
        }
    }
}

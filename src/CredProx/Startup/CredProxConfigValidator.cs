using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Configuration;
using Yarp.ReverseProxy.Configuration;

namespace CredProx;

/// <summary>
/// The CredProx <see cref="IConfigValidator"/>:
/// YARP runs every registered validator when it loads the proxy configuration — at startup
/// and on every reload — and rejects a load whose validation fails, keeping the previously
/// applied configuration serving. This closes the gap where the startup gate was one-shot:
/// a reload introducing an unknown <c>CredProx.Credential</c>, <c>CredProx.Destination</c>
/// or <c>CredProx.Connection</c> reference is refused with the same clear messages as
/// startup, instead of failing per request afterwards.
/// </summary>
/// <remarks>
/// <para>
/// Checks run against the <em>live</em> registries (the reload-aware providers), so a
/// reload that adds a connection and a route referencing it in the same change validates.
/// A reference the registry does not (yet) have is accepted when the current configuration
/// declares it: the registry rebind and YARP's configuration load are both triggered by the
/// same reload, and the validator must not reject a load over a rebind that has not landed
/// this instant. A reference missing from both is refused.
/// </para>
/// <para>
/// Messages name references, never values.
/// </para>
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class CredProxConfigValidator : IConfigValidator
{
    private readonly CredentialRegistryProvider _credentials;
    private readonly DestinationRegistryProvider _destinations;
    private readonly ConnectionRegistryProvider _connections;
    private readonly IConfiguration _configuration;

    /// <summary>Creates the validator over the live registries and the live configuration.</summary>
    /// <param name="credentials">The reload-aware credential registry.</param>
    /// <param name="destinations">The reload-aware destination registry.</param>
    /// <param name="connections">The reload-aware connection registry.</param>
    /// <param name="configuration">The application configuration root.</param>
    internal CredProxConfigValidator(
        CredentialRegistryProvider credentials,
        DestinationRegistryProvider destinations,
        ConnectionRegistryProvider connections,
        IConfiguration configuration)
    {
        _credentials = credentials ?? throw new ArgumentNullException(nameof(credentials));
        _destinations = destinations ?? throw new ArgumentNullException(nameof(destinations));
        _connections = connections ?? throw new ArgumentNullException(nameof(connections));
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
    }

    /// <inheritdoc />
    public ValueTask<IList<Exception>> ValidateRouteAsync(RouteConfig route)
    {
        ArgumentNullException.ThrowIfNull(route);

        var errors = new List<Exception>();
        ProxyMetadataRules.CheckRoute(
            route,
            CredentialReference,
            destinationName =>
                _destinations.Current.TryGet(destinationName, out _)
                || _configuration.GetSection("CredProx:Destinations").GetSection(destinationName).GetChildren().Any(),
            ConnectionExists,
            message => errors.Add(new InvalidOperationException(message)));

        return new ValueTask<IList<Exception>>(errors);
    }

    /// <inheritdoc />
    public ValueTask<IList<Exception>> ValidateClusterAsync(ClusterConfig cluster)
    {
        ArgumentNullException.ThrowIfNull(cluster);

        var errors = new List<Exception>();
        ProxyMetadataRules.CheckCluster(
            cluster, ConnectionExists, message => errors.Add(new InvalidOperationException(message)));

        return new ValueTask<IList<Exception>>(errors);
    }

    private (bool Known, string? ConnectionName) CredentialReference(string credentialName)
    {
        var binding = _credentials.Current.TryGet(credentialName, out var found) ? found : null;
        var declaredInConfig = _configuration
            .GetSection("CredProx:Credentials").GetSection(credentialName).GetChildren().Any();
        if (binding is null && !declaredInConfig)
        {
            return (false, null);
        }

        // The Connection reference comes from the bound credential when it is live, else
        // straight from the configuration the load is built on.
        var connectionName = binding?.ConnectionName
            ?? _configuration[$"CredProx:Credentials:{credentialName}:Connection"];
        return (true, string.IsNullOrEmpty(connectionName) ? null : connectionName);
    }

    private bool ConnectionExists(string connectionName) =>
        _connections.Current.TryGet(connectionName, out _)
        || _configuration.GetSection("CredProx:Connections").GetSection(connectionName).GetChildren().Any();
}

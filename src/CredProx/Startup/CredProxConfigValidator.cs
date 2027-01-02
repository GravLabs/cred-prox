using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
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
/// A route that names a credential, and a cluster that names a connection, are also refused
/// unless the credential, destination and connection registries are all bound from the
/// configuration as it stands now: otherwise YARP could apply a retargeted route or cluster
/// while a registry still serves the previous definitions, and a credential would go to an
/// upstream it was never configured for. A registry that has not yet seen the reload binds it
/// on the spot (YARP's reload can run before the registries' own reload callbacks), so the
/// hold only bites when a registry's rebind failed or was held; the previous proxy
/// configuration then keeps serving until a reload binds cleanly. At startup every registry
/// has just bound, so the hold never applies there.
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
    private readonly IReadOnlySet<string> _claimedKeys;
    private readonly bool _refuseUnclaimed;
    private readonly Microsoft.Extensions.Logging.ILogger<CredProxConfigValidator> _logger;

    /// <summary>
    /// Creates the validator over the live registries and the live configuration. The
    /// registries are internal infrastructure, so they are resolved from the service
    /// provider rather than taken as parameters: the constructor's parameter types stay
    /// public and the typed DI registration can construct it.
    /// </summary>
    /// <param name="services">The host's service provider, carrying the live registries.</param>
    public CredProxConfigValidator(
        IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        var configuration = services.GetRequiredService<IConfiguration>();
        var claims = services.GetServices<IRouteMetadataClaims>();
        var routeMetadataOptions = services.GetRequiredService<RouteMetadataOptions>();
        var logger = services.GetRequiredService<Microsoft.Extensions.Logging.ILogger<CredProxConfigValidator>>();
        _credentials = services.GetRequiredService<CredentialRegistryProvider>();
        _destinations = services.GetRequiredService<DestinationRegistryProvider>();
        _connections = services.GetRequiredService<ConnectionRegistryProvider>();
        _configuration = configuration;
        _claimedKeys = Union(claims);
        _refuseUnclaimed = routeMetadataOptions?.UnknownKeys == "Refuse";
        _logger = logger;
    }

    private static IReadOnlySet<string> Union(IEnumerable<IRouteMetadataClaims> claims)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var claim in claims)
        {
            foreach (var key in claim.ClaimedKeys)
            {
                set.Add(key);
            }
        }

        return set;
    }

    /// <inheritdoc />
    public ValueTask<IList<Exception>> ValidateRouteAsync(RouteConfig route)
    {
        ArgumentNullException.ThrowIfNull(route);

        // First, so the reference checks below read registries that caught up.
        var unbound = Names(route.Metadata, CredProxMetadata.Credential) ? UnboundRegistry() : null;
        var errors = new List<Exception>();
        ProxyMetadataRules.CheckRoute(
            route,
            CredentialReference,
            destinationName =>
                _destinations.Current.TryGet(destinationName, out _)
                || _configuration.GetSection("CredProx:Destinations").GetSection(destinationName).GetChildren().Any(),
            ConnectionExists,
            message => errors.Add(new InvalidOperationException(message)));

        if (unbound is not null)
        {
            errors.Add(new InvalidOperationException(
                $"Route '{route.RouteId}' names a credential, but the CredProx {unbound} registry has not bound the current configuration (its rebind failed or is held); the previous proxy configuration keeps serving."));
        }

        ProxyMetadataRules.CheckRouteMetadataClaims(
            route,
            _claimedKeys,
            _refuseUnclaimed,
            message => errors.Add(new InvalidOperationException(message)),
            message => _logger.LogWarning("{Message}", message));

        return new ValueTask<IList<Exception>>(errors);
    }

    /// <inheritdoc />
    public ValueTask<IList<Exception>> ValidateClusterAsync(ClusterConfig cluster)
    {
        ArgumentNullException.ThrowIfNull(cluster);

        var unbound = Names(cluster.Metadata, CredProxMetadata.Connection) ? UnboundRegistry() : null;
        var errors = new List<Exception>();
        ProxyMetadataRules.CheckCluster(
            cluster, ConnectionExists, message => errors.Add(new InvalidOperationException(message)));

        if (unbound is not null)
        {
            errors.Add(new InvalidOperationException(
                $"Cluster '{cluster.ClusterId}' names a connection, but the CredProx {unbound} registry has not bound the current configuration (its rebind failed or is held); the previous proxy configuration keeps serving."));
        }

        return new ValueTask<IList<Exception>>(errors);
    }

    private static bool Names(IReadOnlyDictionary<string, string>? metadata, string key) =>
        metadata is not null && metadata.TryGetValue(key, out var name) && !string.IsNullOrEmpty(name);

    // Every registry is asked, so each catches up on a reload it has not yet tried.
    // Fail closed, as for the completeness hold: while ANY registry's latest attempt
    // failed or was held, the load is refused and the previous proxy configuration
    // keeps serving — a chronically broken section holds the whole reload until it
    // loads cleanly.
    private string? UnboundRegistry()
    {
        var credentials = _credentials.BindsCurrentConfiguration();
        var destinations = _destinations.BindsCurrentConfiguration();
        var connections = _connections.BindsCurrentConfiguration();
        return !credentials ? "credential"
            : !destinations ? "destination"
            : !connections ? "connection"
            : null;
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

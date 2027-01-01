using CredProx;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registers the shared <c>credprox-token</c> named client.</summary>
internal static class CredProxTokenClientServiceCollectionExtensions
{
    /// <summary>
    /// Configures the <c>credprox-token</c> client: the core's LoginExchange registration and
    /// Identity's OAuth registration both call this. Every call sets the non-redirecting
    /// primary handler, so a registration overrides a redirecting handler configured before
    /// it; the guard is added once, so a second call does not stack a second guard.
    /// Credential acquisition never follows redirects: the default transport refuses 3xx
    /// outright, and the guard refuses the response of a followed redirect even when a host
    /// supplies its own redirecting primary handler afterwards.
    /// </summary>
    internal static IServiceCollection AddCredProxTokenClient(this IServiceCollection services)
    {
        var client = services.AddHttpClient(CredProxHttpClientNames.TokenClient)
            .ConfigurePrimaryHttpMessageHandler(static () => new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                // Cookies never cross credentials or partitions (same rule as the
                // connection-scoped token client above).
                UseCookies = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            });

        if (services.TryAddMarker<TokenClientConfigured>())
        {
            client.AddHttpMessageHandler(static () => new RedirectRefusingHandler(RedirectRefusingHandler.CredentialRefusal));
            client.AddHttpMessageHandler(static () => new CredentialResponseSizeHandler());
        }

        return services;
    }
}

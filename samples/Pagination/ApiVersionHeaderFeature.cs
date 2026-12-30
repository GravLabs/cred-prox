using CredProx;
using CredProx.Abstractions;
using Yarp.ReverseProxy.Model;

/// <summary>
/// An <see cref="IRequestFeature"/>: adds the API version header a vendor requires,
/// taken from the route's <c>Vendor.ApiVersion</c> metadata. Routes without that
/// metadata are left alone.
/// </summary>
public sealed class ApiVersionHeaderFeature : IRequestFeature
{
    /// <summary>The route metadata key that carries the version.</summary>
    public const string MetadataKey = "Vendor.ApiVersion";

    /// <summary>The header the vendor reads the version from.</summary>
    public const string HeaderName = "X-Api-Version";

    /// <inheritdoc />
    public Stage Stage => Stage.ShapeHeaders;

    /// <inheritdoc />
    public ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        var metadata = context.Features.Get<IReverseProxyFeature>()?.Route.Config.Metadata;
        if (context.Features.Get<CredProxRequestState>() is { } state
            && metadata is not null
            && metadata.TryGetValue(MetadataKey, out var version))
        {
            // The outbound request is the one to shape; the caller's own copy of the
            // header, if any, is replaced rather than merged.
            state.ProxyRequest.Headers.Remove(HeaderName);
            state.ProxyRequest.Headers.TryAddWithoutValidation(HeaderName, version);
        }

        return ValueTask.CompletedTask;
    }
}

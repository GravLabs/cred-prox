using Yarp.ReverseProxy.Configuration;

namespace CredProx;

/// <summary>
/// The carrier that lets DI construct a wrapped provider's original - including YARP's own
/// internal <c>ConfigurationConfigProvider</c> - without reflection: the original descriptor is
/// re-registered under its own implementation type (which MS DI builds, internal or not) and
/// handed here. Registration order of the holders matches the originals, so the wrapper pairing
/// in CredProxReverseProxyBuilderExtensions.WrapProxyConfigProviders is by position.
/// </summary>
internal sealed class ProxyConfigOriginalHolder(IProxyConfigProvider inner)
{
    public IProxyConfigProvider Inner { get; } = inner ?? throw new ArgumentNullException(nameof(inner));
}

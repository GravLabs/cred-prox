namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// names the <see cref="Yarp.ReverseProxy.Configuration.IProxyConfigProvider"/>
/// registrations the wrapping pass left in place unwrapped because it could not re-add them
/// exactly — keyed registrations and unrecognized descriptor shapes. Registered only when at
/// least one was skipped. The startup validator merges these names with the providers it finds
/// unwrapped at runtime, so a skipped provider is never silently unprotected and, through the
/// merged distinct set, never named twice.
/// </summary>
internal sealed class ProxyConfigUnwrappedRegistrations(IReadOnlyList<string> names)
{
    public IReadOnlyList<string> Names { get; } = names;
}

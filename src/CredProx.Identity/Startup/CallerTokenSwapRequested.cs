using Microsoft.Extensions.DependencyInjection;

namespace CredProx;

/// <summary>
/// Registration marker: the host called
/// <see cref="CredProxCallerTokenServiceCollectionExtensions.AddCredProxCallerTokenAuthentication"/>
/// with a <c>registerScheme</c> callback. The startup guard resolves it
/// optionally to tell a no-handler swap (warn) from a host that never registered the
/// token layer (silent). Internal: no public surface.
/// </summary>
internal sealed class CallerTokenSwapRequested;

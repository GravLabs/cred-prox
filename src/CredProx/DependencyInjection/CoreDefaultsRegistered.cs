using Microsoft.Extensions.Configuration;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Registration marker for <see cref="CredProxServiceCollectionExtensions.AddCredProx"/>:
/// its presence means the core defaults are registered, so a repeated call is a no-op.
/// It carries the configuration pass the host handed the entry — the reverse-proxy leg
/// reads it back from here, because a web host's own IConfiguration registration (by
/// factory) gives the leg nothing to read at registration time.
/// Internal: no public surface, and hosts never resolve it.
/// </summary>
internal sealed record CoreDefaultsRegistered(IConfiguration Configuration);

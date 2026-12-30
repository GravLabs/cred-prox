using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// Holds the live <see cref="DestinationRegistry"/> and rebinds it when the secret source's
/// change token fires: a reload that adds a destination
/// makes it resolvable without a restart, and one that removes a destination takes it out.
/// Destination entries are plain data, so a rebind replaces the whole registry. The
/// config-backed secret source refreshes its snapshot only from a completely-loaded
/// configuration (see <see cref="IConfigurationBackedSecretSource.CaptureConfigurationValues"/>):
/// on a failed load, the previous registry AND its secrets are kept - a bad reload must not
/// take down a running proxy.
/// </summary>
/// <remarks>
/// The initial bind happens in the constructor — the startup validator resolves this
/// service, so destination configuration is fully validated before the proxy serves
/// traffic. The change signal is <see cref="ISecretSource.GetChangeToken"/>, the same
/// reload signal the credential and connection registries follow.
/// </remarks>
[Experimental("CREDPROX001")]
internal sealed class DestinationRegistryProvider
{
    private readonly ReloadingRegistry<DestinationRegistry> _registry;

    /// <summary>Creates the provider and performs the initial bind.</summary>
    /// <param name="binder">The destination binder.</param>
    /// <param name="secretSource">The source whose change token triggers a rebind.</param>
    /// <param name="logger">Logs rebind outcomes.</param>
    /// <exception cref="Microsoft.Extensions.Options.OptionsValidationException">
    /// The initial bind fails — startup fails.
    /// </exception>
    public DestinationRegistryProvider(
        DestinationBinder binder,
        ISecretSource secretSource,
        ILogger<DestinationRegistryProvider> logger)
    {
        ArgumentNullException.ThrowIfNull(binder);
        ArgumentNullException.ThrowIfNull(secretSource);
        ArgumentNullException.ThrowIfNull(logger);

        _registry = new ReloadingRegistry<DestinationRegistry>(
            binder.Bind(),
            _ => binder.Bind(),
            secretSource,
            configuration: null,
            _ => logger.LogInformation("CredProx destinations rebound after a configuration change."),
            ex => logger.LogError(
                ex,
                "CredProx destinations failed to rebind after a configuration change; keeping the previous registry."));
    }

    /// <summary>The registry to serve requests from; swapped atomically on rebind.</summary>
    public DestinationRegistry Current => _registry.Current;
}

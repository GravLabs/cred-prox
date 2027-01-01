using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// Holds the live <see cref="DestinationRegistry"/> and rebinds it when the secret source's
/// change token or the host configuration's reload token fires: a reload that adds a destination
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
/// traffic. The change signals are <see cref="ISecretSource.GetChangeToken"/> and, for a
/// host whose secret source does not watch configuration, the configuration's reload token:
/// the same signals every registry follows.
/// </remarks>
[Experimental("CREDPROX001")]
internal sealed class DestinationRegistryProvider
{
    private readonly ReloadingRegistry<DestinationRegistry> _registry;

    /// <summary>Creates the provider and performs the initial bind.</summary>
    /// <param name="binder">The destination binder.</param>
    /// <param name="secretSource">The source whose change token triggers a rebind.</param>
    /// <param name="logger">Logs rebind outcomes.</param>
    /// <param name="configuration">
    /// The host configuration whose reload token also triggers a rebind, for hosts that replaced
    /// <see cref="ISecretSource"/> with a source that does not watch configuration. Optional:
    /// when null, or when the source already watches this same configuration, the secret
    /// source's own change token stays the only trigger.
    /// </param>
    /// <exception cref="Microsoft.Extensions.Options.OptionsValidationException">
    /// The initial bind fails — startup fails.
    /// </exception>
    /// <param name="gate">The shared hold every registry commits against; a failed
    /// rebind holds all of them until each rebinds the current configuration again.</param>
    public DestinationRegistryProvider(
        DestinationBinder binder,
        ISecretSource secretSource,
        ILogger<DestinationRegistryProvider> logger,
        IConfiguration? configuration = null,
        ReloadHoldGate? gate = null)
    {
        ArgumentNullException.ThrowIfNull(binder);
        ArgumentNullException.ThrowIfNull(secretSource);
        ArgumentNullException.ThrowIfNull(logger);

        _registry = new ReloadingRegistry<DestinationRegistry>(
            binder.Bind(),
            _ => binder.Bind(),
            secretSource,
            configuration,
            _ => logger.LogInformation("CredProx destinations rebound after a configuration change."),
            // The reason only where it is known to be value-free; a foreign exception logs its
            // type alone, and the exception object never rides along (its rendering is its message).
            ex => logger.LogError(
                "CredProx destinations failed to rebind after a configuration change ({Reason}); keeping the previous registry.",
                RebindFailure.Describe(ex)),
            gate);
    }

    /// <summary>The registry to serve requests from; swapped atomically on rebind.</summary>
    public DestinationRegistry Current => _registry.Current;    /// <summary>The configuration root this registry's generations pair with.</summary>
    internal IConfiguration? GenerationSource => _registry.GenerationSource;

    /// <summary>
    /// Whether <see cref="Current"/> was bound from the configuration as it stands now,
    /// catching up on a reload this registry has not yet tried.
    /// </summary>
    internal bool BindsCurrentConfiguration() => _registry.BindsCurrentConfiguration();
}

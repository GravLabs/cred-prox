using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// Holds the live <see cref="CredentialRegistry"/> and rebinds it when the secret source's
/// change token or the host configuration's reload token fires (config reload). Rebinding
/// recreates each credential's scoped <see cref="ISecretAccessor"/>, so a reload that adds
/// a <c>secret:</c> reference to a credential's section takes effect without a restart —
/// the accessor allow-lists are snapshots by design. The config-backed secret source
/// refreshes its snapshot only from a completely-loaded configuration (see
/// <see cref="IConfigurationBackedSecretSource.CaptureConfigurationValues"/>): on a failed
/// load, the previous registry AND its secrets are kept - a bad reload must not take down
/// a running proxy, and the kept registry keeps resolving.
/// </summary>
/// <remarks>
/// The initial bind happens in the constructor — the startup validator resolves this
/// service, so credential configuration is fully validated before the proxy serves
/// traffic (no lazy first-request binding).
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class CredentialRegistryProvider
{
    private readonly ReloadingRegistry<CredentialRegistry> _registry;

    /// <summary>Creates the provider and performs the initial bind.</summary>
    /// <param name="binder">The credential binder.</param>
    /// <param name="secretSource">The source whose change token triggers a rebind.</param>
    /// <param name="logger">Logs rebind outcomes; messages name references, never values.</param>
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
    internal CredentialRegistryProvider(
        CredentialBinder binder,
        ISecretSource secretSource,
        ILogger<CredentialRegistryProvider> logger,
        IConfiguration? configuration = null,
        ReloadHoldGate? gate = null)
    {
        ArgumentNullException.ThrowIfNull(binder);
        ArgumentNullException.ThrowIfNull(secretSource);
        ArgumentNullException.ThrowIfNull(logger);

        _registry = new ReloadingRegistry<CredentialRegistry>(
            binder.Bind(),
            _ => binder.Bind(),
            secretSource,
            configuration,
            _ => logger.LogInformation("CredProx credentials rebound after a configuration change."),
            // The reason only where it is known to be value-free; a foreign exception logs its
            // type alone, and the exception object never rides along (its rendering is its message).
            ex => logger.LogError(
                "CredProx credentials failed to rebind after a configuration change ({Reason}); keeping the previous registry.",
                RebindFailure.Describe(ex)),
            gate);
    }

    /// <summary>The registry to serve requests from; swapped atomically on rebind.</summary>
    public CredentialRegistry Current => _registry.Current;    /// <summary>The configuration root this registry's generations pair with.</summary>
    internal IConfiguration? GenerationSource => _registry.GenerationSource;

    /// <summary>
    /// Whether <see cref="Current"/> was bound from the configuration as it stands now,
    /// catching up on a reload this registry has not yet tried.
    /// </summary>
    internal bool BindsCurrentConfiguration() => _registry.BindsCurrentConfiguration();
}

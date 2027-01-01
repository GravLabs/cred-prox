using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// Holds the live <see cref="ConnectionRegistry"/> and rebinds it when the secret source's
/// change token or the host configuration's reload token fires: a reload that adds a connection makes
/// it resolvable without a restart, and one that removes a connection takes it out.
/// Rebinding is incremental — a connection whose <c>ClientCertificate</c> and
/// <c>ClientCertificatePassword</c> references are unchanged keeps its existing
/// <see cref="ClientCertificateConnection"/> object, so its <see cref="ClientCertificateConnection.Version"/>
/// stays monotonic (the client factory's reuse stamp depends on it) and a rotated secret
/// value is picked up by <see cref="ClientCertificateConnection.Refresh"/> on the same
/// object. The config-backed secret source refreshes its snapshot only from a
/// completely-loaded configuration (see
/// <see cref="IConfigurationBackedSecretSource.CaptureConfigurationValues"/>): on a failed
/// load, the previous registry AND its secrets are kept - a bad reload must not take down
/// a running proxy, and the kept certificate keeps serving with the values that built it.
/// </summary>
/// <remarks>
/// The initial bind happens in the constructor — the startup validator resolves this
/// service, so connection configuration is fully validated before the proxy serves
/// traffic.
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class ConnectionRegistryProvider
{
    private readonly ReloadingRegistry<ConnectionRegistry> _registry;

    /// <summary>Creates the provider and performs the initial bind.</summary>
    /// <param name="binder">The connection binder.</param>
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
    internal ConnectionRegistryProvider(
        ConnectionBinder binder,
        ISecretSource secretSource,
        ILogger<ConnectionRegistryProvider> logger,
        IConfiguration? configuration = null,
        ReloadHoldGate? gate = null)
    {
        ArgumentNullException.ThrowIfNull(binder);
        ArgumentNullException.ThrowIfNull(secretSource);
        ArgumentNullException.ThrowIfNull(logger);

        _registry = new ReloadingRegistry<ConnectionRegistry>(
            binder.Bind(),
            binder.Rebind,
            secretSource,
            configuration,
            _ => logger.LogInformation("CredProx connections rebound after a configuration change."),
            // The reason only where it is known to be value-free; a foreign exception logs its
            // type alone, and the exception object never rides along (its rendering is its message).
            ex => logger.LogError(
                "CredProx connections failed to rebind after a configuration change ({Reason}); keeping the previous registry.",
                RebindFailure.Describe(ex)),
            gate);
    }

    /// <summary>The registry to serve requests from; swapped atomically on rebind.</summary>
    public ConnectionRegistry Current => _registry.Current;    /// <summary>The configuration root this registry's generations pair with.</summary>
    internal IConfiguration? GenerationSource => _registry.GenerationSource;

    /// <summary>
    /// Whether <see cref="Current"/> was bound from the configuration as it stands now,
    /// catching up on a reload this registry has not yet tried.
    /// </summary>
    internal bool BindsCurrentConfiguration() => _registry.BindsCurrentConfiguration();
}

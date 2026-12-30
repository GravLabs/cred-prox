using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// Holds the live <see cref="CredentialRegistry"/> and rebinds it when the secret source's
/// change token fires (config reload). Rebinding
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
    /// <exception cref="Microsoft.Extensions.Options.OptionsValidationException">
    /// The initial bind fails — startup fails.
    /// </exception>
    internal CredentialRegistryProvider(
        CredentialBinder binder,
        ISecretSource secretSource,
        ILogger<CredentialRegistryProvider> logger)
    {
        ArgumentNullException.ThrowIfNull(binder);
        ArgumentNullException.ThrowIfNull(secretSource);
        ArgumentNullException.ThrowIfNull(logger);

        _registry = new ReloadingRegistry<CredentialRegistry>(
            binder.Bind(),
            _ => binder.Bind(),
            secretSource,
            configuration: null,
            _ => logger.LogInformation("CredProx credentials rebound after a configuration change."),
            // A binding failure can surface a provider or secret-source message, so the log
            // carries the failure kind only: no exception object (its text lands in the log
            // entry) and no message.
            ex => logger.LogError(
                "CredProx credentials failed to rebind after a configuration change ({ErrorType}); keeping the previous registry.",
                ex.GetType().Name));
    }

    /// <summary>The registry to serve requests from; swapped atomically on rebind.</summary>
    public CredentialRegistry Current => _registry.Current;
}

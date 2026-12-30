using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// Holds the live <see cref="KillSwitchRegistry"/> and rebinds it when the
/// secret source's change token fires and, when the host passes one, when the host
/// configuration reloads — the caller registry's reload story, because flipping a
/// switch is exactly a configuration change. A source backed by that same
/// configuration already covers its reloads through its own token, so the second
/// watch registers only for a replaced source. The
/// config-backed secret source refreshes its snapshot only from a completely-loaded
/// configuration (see <see cref="IConfigurationBackedSecretSource.CaptureConfigurationValues"/>):
/// on a failed load, the previous state AND its secrets are kept. A rebind that fails
/// keeps the previous switch state and logs: a typo introduced by a reload must not
/// silently re-enable a vendor the operator had taken out of service, and must not drop
/// the whole switch either — the last known-good state keeps guarding.
/// </summary>
internal sealed class KillSwitchRegistryProvider
{
    private readonly ReloadingRegistry<KillSwitchRegistry> _registry;

    /// <summary>Creates the provider and performs the initial bind.</summary>
    /// <param name="binder">The kill-switch binder.</param>
    /// <param name="secretSource">The source whose change token triggers a rebind.</param>
    /// <param name="logger">Logs rebind outcomes; messages count ids, never carry values.</param>
    /// <param name="configuration">
    /// The host configuration whose reload token also triggers a rebind, for hosts that replaced
    /// <see cref="ISecretSource"/> with a source that does not watch configuration. Optional:
    /// when null, or when the source already watches this same configuration, the secret
    /// source's own change token stays the only trigger.
    /// </param>
    /// <exception cref="Microsoft.Extensions.Options.OptionsValidationException">
    /// The initial bind fails — startup fails.
    /// </exception>
    public KillSwitchRegistryProvider(
        KillSwitchBinder binder,
        ISecretSource secretSource,
        ILogger<KillSwitchRegistryProvider> logger,
        IConfiguration? configuration = null)
    {
        ArgumentNullException.ThrowIfNull(binder);
        ArgumentNullException.ThrowIfNull(secretSource);
        ArgumentNullException.ThrowIfNull(logger);

        // Flipping a switch is editing configuration. When the secret source is not backed
        // by this configuration (a host that replaced it), its change token fires only when
        // the host raises it, so the reload token is the only channel a switch edit can take:
        // follow it the way the caller registry does. A config-backed host still rebinds
        // exactly once per reload. A duplicate rebind is only possible for a replaced source
        // that watches the same root by other means; it costs one extra Information line with
        // identical counts, and the registry swap is atomic and idempotent, which is why this
        // provider needs no attempt-stamp (the caller provider does: its binder resolves
        // secrets, so a duplicate attempt double-logs and double-resolves).
        _registry = new ReloadingRegistry<KillSwitchRegistry>(
            binder.Bind(),
            _ => binder.Bind(),
            secretSource,
            configuration,
            current => logger.LogInformation(
                "CredProx kill switch rebound: {Clusters} cluster(s) and {Callers} caller(s) out of service.",
                current.DisabledClusterCount,
                current.DisabledCallerCount),
            // The reason only where it is known to be value-free; a foreign exception logs its
            // type alone, and the exception object never rides along (its rendering is its message).
            ex => logger.LogError(
                "CredProx kill switch failed to rebind after a configuration change ({Reason}); keeping the previous switch state.",
                RebindFailure.Describe(ex)));
    }

    /// <summary>The switch state to serve requests from; swapped atomically on rebind.</summary>
    public KillSwitchRegistry Current => _registry.Current;
}

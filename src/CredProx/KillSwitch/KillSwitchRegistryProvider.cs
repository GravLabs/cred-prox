using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;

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
    private readonly KillSwitchBinder _binder;
    private readonly ISecretSource _secretSource;
    private readonly ILogger<KillSwitchRegistryProvider> _logger;
    private volatile KillSwitchRegistry _current;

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

        _binder = binder;
        _secretSource = secretSource;
        _logger = logger;
        _current = binder.Bind();

        // ChangeToken.OnChange re-arms, so this keeps firing across reloads; the
        // registration lives as long as this singleton.
        // The completeness hold skips the rebind while a watched config file failed to load;
        // binding against that partial configuration would drop its switches (18:03Z).
        ChangeToken.OnChange(secretSource.GetChangeToken, RebindUnlessHeld);

        // Flipping a switch is editing configuration. When the secret source is not backed
        // by this configuration — a host that replaced it — its change token fires only when
        // the host raises it, so the reload token is the only channel a switch edit can take;
        // follow it the way the caller registry does. When the source IS backed by this same
        // configuration (reference check), its own token already covers every reload of that
        // root and the second watch never registers: a config-backed host rebinds exactly
        // once per reload, exactly as before. A duplicate rebind is only possible for a
        // replaced source that watches the same root by other means; it costs one extra
        // Information line with identical counts, and the registry swap is atomic and
        // idempotent — which is why this provider needs no attempt-stamp (the caller provider
        // does: its binder resolves secrets, so a duplicate attempt double-logs and
        // double-resolves).
        if (configuration is not null && !SourceAlreadyWatchesConfiguration(secretSource, configuration))
        {
            ChangeToken.OnChange(configuration.GetReloadToken, RebindUnlessHeld);
        }
    }

    /// <summary>The switch state to serve requests from; swapped atomically on rebind.</summary>
    public KillSwitchRegistry Current => _current;

    private static bool SourceAlreadyWatchesConfiguration(
        ISecretSource secretSource,
        IConfiguration configuration) =>
        secretSource is IConfigurationBackedSecretSource bound &&
        ReferenceEquals(bound.Configuration, configuration);

    private void RebindUnlessHeld()
    {
        if (_secretSource is IConfigurationBackedSecretSource backed && backed.Completeness.ShouldHold())
        {
            return;
        }

        Rebind();
    }

    private void Rebind()
    {
        try
        {
            _current = _binder.Bind();
            _logger.LogInformation(
                "CredProx kill switch rebound: {Clusters} cluster(s) and {Callers} caller(s) out of service.",
                _current.DisabledClusterCount,
                _current.DisabledCallerCount);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogError(
                ex,
                "CredProx kill switch failed to rebind after a configuration change; keeping the previous switch state.");
        }
    }
}

using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

namespace CredProx;

/// <summary>
/// Holds a live registry and rebinds it when a reload signal fires, keeping the previous
/// registry when a rebind fails: a bad reload must not take down a running proxy.
/// </summary>
/// <remarks>
/// The secret source's change token is always a trigger. When a configuration root is
/// given, its reload token is a second trigger, but only for a source that does not
/// already watch that same root: a configuration-backed source over it fires on every
/// reload of the root, so a second watch would only deliver the same reload again. Each
/// owner supplies its own outcome logging, so log categories and text stay its own.
/// <para>
/// Each bind is paired with the configuration root's reload token read before the bind, the
/// same pairing the configuration secret source uses: a registry whose paired token has not
/// fired serves the configuration as it stands now. YARP's reload callback can run before this
/// registry's own trigger, so <see cref="BindsCurrentConfiguration"/> catches up on demand,
/// and a root-derived trigger then skips the reload already attempted.
/// </para>
/// </remarks>
/// <typeparam name="T">The registry type.</typeparam>
internal sealed class ReloadingRegistry<T>
    : ReloadHoldGate.IReloadGateTarget

    where T : class
{
    private readonly Func<T, T> _rebind;
    private readonly Action<Exception> _rebindFailed;
    private readonly ISecretSource _secretSource;
    private readonly Action<T> _onRebound;
    private readonly object _rebindGate = new();
    private readonly IConfiguration? _generationSource;
    private volatile T _current;

    // The root reload tokens paired with the last bind attempt and the last committed bind.
    // A fired token means the configuration reloaded after that bind read it.
    private volatile IChangeToken? _attempted;
    private volatile IChangeToken? _bound;

    // Only consulted without a configuration root to pair with.
    private volatile bool _lastRebindFailed;
    private readonly ReloadHoldGate? _gate;
    // The hold version this registry's last successful commit stamped itself with; a
    // hold after that commit leaves the registry unbound until it rebinds again.
    private volatile int _committedAtHoldVersion;

    /// <summary>Starts serving <paramref name="initial"/> and arms the reload triggers.</summary>
    /// <param name="initial">The registry from the initial bind.</param>
    /// <param name="rebind">Builds the next registry from the current one.</param>
    /// <param name="secretSource">The source whose change token triggers a rebind.</param>
    /// <param name="configuration">
    /// The configuration root whose reload token also triggers a rebind, or
    /// <see langword="null"/> for the secret source's token only.
    /// </param>
    /// <param name="onRebound">Called with the new registry after a successful rebind.</param>
    /// <param name="onRebindFailed">Called when a rebind throws; the previous registry stays.</param>
    /// <param name="gate">The shared hold every registry commits against; a failed
    /// rebind holds all of them until each rebinds the current configuration again.</param>
    public ReloadingRegistry(
        T initial,
        Func<T, T> rebind,
        ISecretSource secretSource,
        IConfiguration? configuration,
        Action<T> onRebound,
        Action<Exception> onRebindFailed,
        ReloadHoldGate? gate = null)
    {
        _current = initial;
        _gate = gate;
        _rebind = rebind;
        _secretSource = secretSource;
        _onRebound = onRebound;
        _rebindFailed = onRebindFailed;
        _generationSource = configuration ?? (secretSource as IConfigurationBackedSecretSource)?.Configuration;
        if (gate is not null && _generationSource is not null)
        {
            // The gate publishes this registry's candidates together with every other
            // gated registry's, keyed by the configuration generation each rebind
            // reads; the initial bind above serves directly, startup unchanged. A
            // registry without a configuration generation keeps the ungated shape:
            // it commits its own rebinds and never joins a publish.
            gate.Register(this);
        }
        _attempted = _bound = _generationSource?.GetReloadToken();

        // ChangeToken.OnChange re-arms, so these keep firing across reloads; the
        // registrations live as long as the owning singleton. A source watching the paired
        // root fires for a root reload, which a catch-up may already have bound.
        var sourceFollowsRoot = _generationSource is not null
            && SourceAlreadyWatchesConfiguration(secretSource, _generationSource);
        Action onSourceChange = sourceFollowsRoot ? RebindUnlessAttempted : Rebind;
        ChangeToken.OnChange(secretSource.GetChangeToken, onSourceChange);
        if (configuration is not null && !SourceAlreadyWatchesConfiguration(secretSource, configuration))
        {
            ChangeToken.OnChange(configuration.GetReloadToken, RebindUnlessAttempted);
        }
    }

    /// <summary>
    /// The registry to serve requests from. Without a gate it is swapped on every
    /// successful rebind; with one, the gate publishes it only when every gated
    /// registry has bound the same version without a failure.
    /// </summary>
    public T Current => _current;

    /// <summary>The configuration root whose reload token pairs each bind, or
    /// <see langword="null"/> when the registry has no configuration generation.
    /// Every gated registry must pair with the SAME root, or their candidates
    /// never share a generation and the publish never completes.</summary>
    internal IConfiguration? GenerationSource => _generationSource;

    /// <summary>
    /// Whether <see cref="Current"/> was bound from the configuration as it stands now. When
    /// the configuration reloaded and this registry has not yet tried that reload, it rebinds
    /// first; a reload whose rebind failed or was held stays unbound until the next reload.
    /// Without a configuration root to pair with, the answer is whether the last rebind succeeded.
    /// </summary>
    private bool BindsHeldGeneration() =>
        _committedAtHoldVersion == (_gate?.HoldVersion ?? 0);

    public bool BindsCurrentConfiguration()
    {
        if (_generationSource is null)
        {
            return !_lastRebindFailed;
        }

        if (IsCurrent(_bound) && BindsHeldGeneration())
        {
            return true;
        }

        lock (_rebindGate)
        {
            if (!IsCurrent(_attempted))
            {
                RebindLocked();
            }

            return IsCurrent(_bound) && BindsHeldGeneration();
        }
    }

    private static bool IsCurrent(IChangeToken? paired) => paired is { HasChanged: false };

    private static bool SourceAlreadyWatchesConfiguration(ISecretSource secretSource, IConfiguration configuration) =>
        secretSource is IConfigurationBackedSecretSource bound && ReferenceEquals(bound.Configuration, configuration);

    private void Rebind()
    {
        lock (_rebindGate)
        {
            RebindLocked();
        }
    }

    private void RebindUnlessAttempted()
    {
        lock (_rebindGate)
        {
            // A root reload already tried (by a catch-up, or the other root-derived trigger)
            // is not bound twice: the outcome and its log line stand.
            if (_generationSource is not null && IsCurrent(_attempted))
            {
                return;
            }

            RebindLocked();
        }
    }

    // Callers hold the gate. One rebind at a time, bind and swap together: the triggers fire on
    // different threads (the secret source's signal, the root's reload, a catch-up), and two
    // overlapping binds could otherwise commit the OLDER configuration over the newer one. Each
    // bind starts from the current state after the previous one committed, so the last trigger's
    // bind is the last to commit. Same discipline as CallerRegistryProvider.
    private void RebindLocked()
    {
        // Pair the root token BEFORE reading: a reload landing during the bind leaves the
        // paired token already fired, so the result never counts as current.
        var generation = _generationSource?.GetReloadToken();
        _attempted = generation;

        // Completeness hold: while a watched config file failed to load, this trigger
        // comes from some other provider's successful reload, and binding now would
        // rebuild the registry without everything the broken file defines. The hold's own
        // lines name the episode; the previous registry serves.
        // Check, bind, check again: a file that fails WHILE the bind reads leaves a
        // partial result, which is discarded so the previous registry keeps serving.
        var completeness = (_secretSource as IConfigurationBackedSecretSource)?.Completeness;
        try
        {
            // Inside the try: nothing about the hold check may escape into the change-token
            // callback; a throw there is reported as a failed rebind, previous registry kept.
            long stamp = 0;
            if (completeness is not null && !completeness.BeginBind(out stamp))
            {
                CredProxDiagnostics.RecordReload("held");
                return;
            }

            var next = _rebind(_current);
            if (completeness is not null && !completeness.BindStillValid(stamp))
            {
                CredProxDiagnostics.RecordReload("held");
                return;
            }

            _bound = generation;
            _lastRebindFailed = false;
            _committedAtHoldVersion = _gate?.HoldVersion ?? 0;
            if (ReferenceEquals(next, _current))
            {
                // The rebind rebuilt nothing: the configuration changed but the registry
                // it produces is the same instance. Counted, not silent.
                CredProxDiagnostics.RecordReload("unchanged");
                return;
            }

            if (_gate is null || generation is null)
            {
                _current = next;
                CredProxDiagnostics.AdvanceConfigGeneration();
                CredProxDiagnostics.RecordReload("applied");
                _onRebound(_current);
            }
            else
            {
                // The candidate waits, tagged with the generation the rebind read:
                // what Current serves switches only when every gated registry has a
                // candidate for the SAME generation without a failure, so a partially
                // failed reload serves none of its new definitions and a stale
                // candidate never joins a newer generation's publish.
                _gate.Submit(this, next, generation);
                CredProxDiagnostics.RecordReload("applied");
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _lastRebindFailed = true;
            CredProxDiagnostics.RecordReload("refused");
            // Every registry is held and this one is failed for the generation it
            // read until its next successful rebind at it: a part that failed after
            // another already committed must not leave that generation serving
            // behind the old proxy configuration.
            _gate?.Fail(this, generation);
            _rebindFailed(ex);
        }
    }

    /// <summary>
    /// The gate's publish step: swaps this registry's served generation to the
    /// candidate its successful rebind submitted. Called with the gate's lock held,
    /// once every gated registry has a candidate for the same version and none is
    /// failed.
    /// </summary>
    void ReloadHoldGate.IReloadGateTarget.CommitGate(object candidate)
    {
        _current = (T)candidate;
        // Stamp the hold version at commit, not at submit: a sibling's failure
        // landing after this registry's submit must not leave the published
        // generation reported as held.
        _committedAtHoldVersion = _gate?.HoldVersion ?? 0;
        CredProxDiagnostics.AdvanceConfigGeneration();
        _onRebound(_current);
    }
}

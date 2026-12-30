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
    where T : class
{
    private readonly Func<T, T> _rebind;
    private readonly ISecretSource _secretSource;
    private readonly Action<T> _onRebound;
    private readonly Action<Exception> _onRebindFailed;
    private readonly object _rebindGate = new();
    private readonly IConfiguration? _generationSource;
    private volatile T _current;

    // The root reload tokens paired with the last bind attempt and the last committed bind.
    // A fired token means the configuration reloaded after that bind read it.
    private volatile IChangeToken? _attempted;
    private volatile IChangeToken? _bound;

    // Only consulted without a configuration root to pair with.
    private volatile bool _lastRebindFailed;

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
    public ReloadingRegistry(
        T initial,
        Func<T, T> rebind,
        ISecretSource secretSource,
        IConfiguration? configuration,
        Action<T> onRebound,
        Action<Exception> onRebindFailed)
    {
        _current = initial;
        _rebind = rebind;
        _secretSource = secretSource;
        _onRebound = onRebound;
        _onRebindFailed = onRebindFailed;
        _generationSource = configuration ?? (secretSource as IConfigurationBackedSecretSource)?.Configuration;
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

    /// <summary>The registry to serve requests from; swapped atomically on rebind.</summary>
    public T Current => _current;

    /// <summary>
    /// Whether <see cref="Current"/> was bound from the configuration as it stands now. When
    /// the configuration reloaded and this registry has not yet tried that reload, it rebinds
    /// first; a reload whose rebind failed or was held stays unbound until the next reload.
    /// Without a configuration root to pair with, the answer is whether the last rebind succeeded.
    /// </summary>
    public bool BindsCurrentConfiguration()
    {
        if (_generationSource is null)
        {
            return !_lastRebindFailed;
        }

        if (IsCurrent(_bound))
        {
            return true;
        }

        lock (_rebindGate)
        {
            if (!IsCurrent(_attempted))
            {
                RebindLocked();
            }

            return IsCurrent(_bound);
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
                return;
            }

            var next = _rebind(_current);
            if (completeness is not null && !completeness.BindStillValid(stamp))
            {
                return;
            }

            _current = next;
            _bound = generation;
            _lastRebindFailed = false;
            _onRebound(_current);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _lastRebindFailed = true;
            _onRebindFailed(ex);
        }
    }
}

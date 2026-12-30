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
    private volatile T _current;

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

        // ChangeToken.OnChange re-arms, so these keep firing across reloads; the
        // registrations live as long as the owning singleton.
        ChangeToken.OnChange(secretSource.GetChangeToken, RebindUnlessHeld);
        if (configuration is not null && !SourceAlreadyWatchesConfiguration(secretSource, configuration))
        {
            ChangeToken.OnChange(configuration.GetReloadToken, RebindUnlessHeld);
        }
    }

    /// <summary>The registry to serve requests from; swapped atomically on rebind.</summary>
    public T Current => _current;

    private static bool SourceAlreadyWatchesConfiguration(ISecretSource secretSource, IConfiguration configuration) =>
        secretSource is IConfigurationBackedSecretSource bound && ReferenceEquals(bound.Configuration, configuration);

    private void RebindUnlessHeld()
    {
        // One rebind at a time, bind and swap together: the two triggers fire on different
        // threads (the secret source's signal, the root's reload), and two overlapping binds
        // could otherwise commit the OLDER configuration over the newer one. Each bind starts
        // from the current state after the previous one committed, so the last trigger's bind
        // is the last to commit. Same discipline as CallerRegistryProvider.
        lock (_rebindGate)
        {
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
                _onRebound(_current);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                _onRebindFailed(ex);
            }
        }
    }
}

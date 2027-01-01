using Microsoft.Extensions.Primitives;
namespace CredProx;
/// <summary>
/// The shared hold every reloading registry commits against, and the publisher of
/// their successful rebinds. When any part of a reload fails, <see cref="Fail"/>
/// bumps the version and marks that registry failed for the configuration
/// generation it read, and every registry whose last successful commit predates
/// it reports itself unbound until it rebinds the current configuration again.
/// <para>
/// A registry's successful rebind does not serve on its own: it submits its
/// candidate here, tagged with the configuration generation the rebind read (the
/// paired root reload token). The gate swaps every registered registry's served
/// generation together — only when every registered registry has a candidate for
/// the SAME generation and none is failed for it. A stale candidate from an older
/// generation never joins a newer generation's publish, and a failure from an
/// older generation never blocks it, so the served credential, destination and
/// connection generations always come from ONE configuration version and a
/// partially failed reload serves NONE of its new definitions. Reloads are rare,
/// so one lock around submit and publish is enough; the publish step runs the
/// registries' onRebound callbacks under that lock, which is safe because those
/// callbacks only log and take no lock of their own.
/// </para>
/// </summary>
internal sealed class ReloadHoldGate
{
    /// <summary>A reloading registry the gate publishes candidates for.</summary>
    internal interface IReloadGateTarget
    {
        /// <summary>Swaps this registry's served generation to the submitted candidate.</summary>
        void CommitGate(object candidate);
    }

    private readonly object _gate = new();
    private readonly List<IReloadGateTarget> _registered = [];
    private readonly Dictionary<IReloadGateTarget, (object Candidate, IChangeToken? Generation)> _candidates = new();
    private readonly Dictionary<IReloadGateTarget, IChangeToken?> _failed = new();
    private int _holdVersion;

    /// <summary>The version every commit stamps itself with.</summary>
    public int HoldVersion => Volatile.Read(ref _holdVersion);

    /// <summary>Registers a gated registry; its candidates publish with everyone else's.</summary>
    public void Register(IReloadGateTarget target)
    {
        lock (_gate)
        {
            _registered.Add(target);
        }
    }

    /// <summary>Holds every registry whose last commit predates this call.</summary>
    public void Hold() => Interlocked.Increment(ref _holdVersion);

    /// <summary>
    /// Records a failed rebind for the configuration generation it read: the
    /// registry is failed for that generation until its next successful rebind at
    /// it, and the hold version bumps so every registry reports itself unbound
    /// until it rebinds again. A failure from an older generation never blocks a
    /// newer generation's publish.
    /// </summary>
    public void Fail(IReloadGateTarget target, IChangeToken? generation)
    {
        lock (_gate)
        {
            _failed[target] = generation;
            // The failure can unblock a publish: a registry that had no candidate
            // and was not yet failed for this generation becomes exempt once it
            // fails for it, so the others' waiting candidates may now publish.
            TryPublishLocked(generation);
        }
        Hold();
    }

    /// <summary>
    /// Submits a successful rebind's candidate, tagged with the configuration
    /// generation the rebind read. The gate publishes all candidates together only
    /// when every registered registry has a candidate for the SAME generation and
    /// none is failed for it; otherwise the candidates wait and every registry
    /// keeps serving its previous generation. A newer generation's candidate
    /// replaces an older one for the same registry.
    /// </summary>
    public void Submit(IReloadGateTarget target, object candidate, IChangeToken? generation)
    {
        lock (_gate)
        {
            _candidates[target] = (candidate, generation);
            if (_failed.TryGetValue(target, out var failedAt) && ReferenceEquals(failedAt, generation))
            {
                // This registry's own failure is resolved at this generation.
                _failed.Remove(target);
            }

            TryPublishLocked(generation);
        }
    }

    // Callers hold the gate lock. Fail closed, as for the completeness hold:
    // while ANY registered registry's latest attempt failed for this generation,
    // nothing new publishes and the previous generations keep serving. As soon as
    // every gated registry has a candidate for the same generation and none is
    // failed for it, all publish together.
    private void TryPublishLocked(IChangeToken? generation)
    {
        foreach (var registered in _registered)
        {
            if (_failed.TryGetValue(registered, out var failedAt)
                && ReferenceEquals(failedAt, generation))
            {
                return; // a failed registry blocks its generation's publish
            }
            if (!_candidates.TryGetValue(registered, out var entry)
                || !ReferenceEquals(entry.Generation, generation))
            {
                return; // not every registry has a candidate for this generation yet
            }
        }
        foreach (var registered in _registered)
        {
            if (_candidates.TryGetValue(registered, out var entry)
                && ReferenceEquals(entry.Generation, generation))
            {
                registered.CommitGate(entry.Candidate);
            }
        }
        _candidates.Clear();
    }
}
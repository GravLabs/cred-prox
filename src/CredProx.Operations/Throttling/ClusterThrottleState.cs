using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Threading.RateLimiting;

namespace CredProx;

/// <summary>
/// One cluster's throttle state: the chained limiter (nullable when no limits are
/// configured) and the vendor-pause deadlines: one for the cluster's unpartitioned traffic
/// and one per (credential, partition) scope. A pause extends monotonically — a second
/// vendor 429 during a pause never shortens it.
/// </summary>
internal sealed class ClusterThrottleState(RateLimiter? limiter, ClusterThrottleRegistry.Effective effective)
{
    private long _pauseUntilUtcTicks;

    // Scopes are built from allow-listed partition values and configured credential names,
    // so the set is bounded by configuration, not by what callers send.
    private readonly ConcurrentDictionary<string, StrongBox<long>> _scopedPauses = new(StringComparer.Ordinal);

    // callers waiting out the vendor pause right now. Pause waiters
    // precede limiter acquisition, so the limiter's queue never counted them.
    private int _pauseWaiters;

    /// <summary>Takes one pause-waiter slot; false when the bound is already full.</summary>
    public bool TryEnterPauseWaiters(int max)
    {
        if (max <= 0)
        {
            return true;
        }

        if (Interlocked.Increment(ref _pauseWaiters) > max)
        {
            Interlocked.Decrement(ref _pauseWaiters);
            return false;
        }

        return true;
    }

    /// <summary>Releases one pause-waiter slot.</summary>
    public void LeavePauseWaiters() => Interlocked.Decrement(ref _pauseWaiters);

    /// <summary>The cluster's limiter, or <see langword="null"/> when the cluster is unlimited.</summary>
    public RateLimiter? Limiter { get; } = limiter;

    /// <summary>The cluster's effective limits.</summary>
    public ClusterThrottleRegistry.Effective Effective { get; } = effective;

    /// <summary>Time left on the vendor pause, or <see cref="TimeSpan.Zero"/>.</summary>
    /// <param name="time">The clock.</param>
    /// <param name="scope">The partition scope, or <see langword="null"/> for the cluster's unpartitioned traffic.</param>
    public TimeSpan PauseRemaining(TimeProvider time, string? scope = null)
    {
        if (scope is null)
        {
            return Remaining(ref _pauseUntilUtcTicks, time);
        }

        return _scopedPauses.TryGetValue(scope, out var box) ? Remaining(ref box.Value, time) : TimeSpan.Zero;
    }

    /// <summary>Pauses the scope until <paramref name="until"/>, extending any existing pause.</summary>
    /// <param name="until">The end of the pause.</param>
    /// <param name="scope">The partition scope, or <see langword="null"/> for the cluster's unpartitioned traffic.</param>
    public void PauseUntil(DateTimeOffset until, string? scope = null)
    {
        if (scope is null)
        {
            Extend(ref _pauseUntilUtcTicks, until);
        }
        else
        {
            Extend(ref _scopedPauses.GetOrAdd(scope, static _ => new StrongBox<long>()).Value, until);
        }
    }

    private static TimeSpan Remaining(ref long pauseUntilUtcTicks, TimeProvider time)
    {
        var until = Volatile.Read(ref pauseUntilUtcTicks);
        if (until == 0)
        {
            return TimeSpan.Zero;
        }

        var remaining = new DateTimeOffset(until, TimeSpan.Zero) - time.GetUtcNow();
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    private static void Extend(ref long pauseUntilUtcTicks, DateTimeOffset until)
    {
        while (true)
        {
            var current = Volatile.Read(ref pauseUntilUtcTicks);
            if (until.UtcTicks <= current)
            {
                return;
            }

            if (Interlocked.CompareExchange(ref pauseUntilUtcTicks, until.UtcTicks, current) == current)
            {
                return;
            }
        }
    }
}

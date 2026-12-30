using System.Collections.Concurrent;
using System.Threading.RateLimiting;

namespace CredProx;

/// <summary>
/// Per-cluster outbound throttle state (limiter plus vendor-pause deadline), keyed by YARP
/// cluster id. Singleton: the state survives cluster-client recreation (a config reload
/// rebuilds handlers, not limiters). Options are bound once at startup; changing limits
/// takes a restart.
/// </summary>
internal sealed class ClusterThrottleRegistry(ThrottleOptions options, TimeProvider time)
{
    private readonly ConcurrentDictionary<string, ClusterThrottleState> _states = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The effective, merged limits for one cluster.</summary>
    internal sealed record Effective(
        int PermitsPerInterval,
        TimeSpan Interval,
        int MaxConcurrency,
        int QueueLimit,
        TimeSpan MaxQueueWait,
        bool PauseOnVendorThrottle,
        TimeSpan MaxPause,
        int MaxPauseWaiters);

    /// <summary>Permits the merged options for a cluster (defaults plus its overrides).</summary>
    internal Effective GetEffective(string clusterId)
    {
        var c = options.Clusters.TryGetValue(clusterId, out var o) ? o : null;
        return new Effective(
            c?.PermitsPerInterval ?? options.PermitsPerInterval,
            c?.Interval ?? options.Interval,
            c?.MaxConcurrency ?? options.MaxConcurrency,
            c?.QueueLimit ?? options.QueueLimit,
            c?.MaxQueueWait ?? options.MaxQueueWait,
            c?.PauseOnVendorThrottle ?? options.PauseOnVendorThrottle,
            c?.MaxPause ?? options.MaxPause,
            c?.MaxPauseWaiters ?? options.MaxPauseWaiters);
    }

    /// <summary>Gets or creates the cluster's limiter state.</summary>
    public ClusterThrottleState GetOrCreate(string clusterId) =>
        _states.GetOrAdd(clusterId, static (id, reg) => reg.CreateState(id), this);

    private ClusterThrottleState CreateState(string clusterId)
    {
        var effective = GetEffective(clusterId);

        List<RateLimiter> limiters = [];
        if (effective.PermitsPerInterval > 0)
        {
            limiters.Add(new FixedWindowRateLimiter(
                effective.PermitsPerInterval,
                effective.Interval,
                effective.QueueLimit,
                time));
        }

        if (effective.MaxConcurrency > 0)
        {
            limiters.Add(new ConcurrencyLimiter(new ConcurrencyLimiterOptions
            {
                PermitLimit = effective.MaxConcurrency,
                QueueLimit = effective.QueueLimit,
            }));
        }

        var limiter = limiters.Count switch
        {
            0 => null,
            1 => limiters[0],
            _ => RateLimiter.CreateChained(limiters.ToArray()),
        };

        return new ClusterThrottleState(limiter, effective);
    }
}

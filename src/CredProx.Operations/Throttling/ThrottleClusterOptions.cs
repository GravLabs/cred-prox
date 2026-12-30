using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Per-cluster throttle overrides; <see langword="null"/> members inherit the default.
/// Bound from <c>CredProx:Throttling:Clusters:&lt;clusterId&gt;</c>.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class ThrottleClusterOptions
{
    /// <summary>Overrides <see cref="ThrottleOptions.PermitsPerInterval"/>.</summary>
    public int? PermitsPerInterval { get; set; }

    /// <summary>Overrides <see cref="ThrottleOptions.Interval"/>.</summary>
    public TimeSpan? Interval { get; set; }

    /// <summary>Overrides <see cref="ThrottleOptions.MaxConcurrency"/>.</summary>
    public int? MaxConcurrency { get; set; }

    /// <summary>Overrides <see cref="ThrottleOptions.QueueLimit"/>.</summary>
    public int? QueueLimit { get; set; }

    /// <summary>Overrides <see cref="ThrottleOptions.MaxQueueWait"/>.</summary>
    public TimeSpan? MaxQueueWait { get; set; }

    /// <summary>Overrides <see cref="ThrottleOptions.PauseOnVendorThrottle"/>.</summary>
    public bool? PauseOnVendorThrottle { get; set; }

    /// <summary>Overrides <see cref="ThrottleOptions.MaxPause"/>.</summary>
    public TimeSpan? MaxPause { get; set; }

    /// <summary>Overrides <see cref="ThrottleOptions.MaxPauseWaiters"/> for this cluster.</summary>
    public int? MaxPauseWaiters { get; set; }
}

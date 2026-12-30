using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// One caller's request budget: at most <see cref="PermitsPerInterval"/> requests per
/// <see cref="Interval"/>, with per-cluster overrides keyed by YARP cluster id. The budget
/// is per caller app — key rotation and delegated per-user tokens share it. Exceeding
/// it answers <c>429 credprox.caller_throttled</c> with <c>Retry-After</c>; unlike the
/// cluster throttle there is no queueing. Single-instance, in-memory scope.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CallerLimits
{
    /// <summary>
    /// Permits allowed per <see cref="Interval"/>; 0 disables the budget (unlimited).
    /// </summary>
    public int PermitsPerInterval { get; set; }

    /// <summary>The budget window; must be positive when <see cref="PermitsPerInterval"/> is set.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>
    /// The default held-window bound: the most inbound request windows this caller
    /// may hold at once (a window is held from budget admission until the response
    /// completes). The budget bounds the admission rate per window; without this
    /// bound a caller whose bodies arrive slowly can hold unbounded windows across
    /// window resets.
    /// </summary>
    public const int DefaultMaxHeldInbound = 256;

    /// <summary>
    /// The most inbound request windows this caller may hold at once. Null keeps the
    /// default, the larger of <see cref="DefaultMaxHeldInbound"/> and the caller's
    /// effective per-window budget for the cluster; 0 disables the bound.
    /// </summary>
    public int? MaxHeldInbound { get; set; }

    /// <summary>
    /// Per-cluster budget overrides keyed by YARP cluster id; a <see langword="null"/>
    /// member inherits the caller default (the idiom <c>CredProx.Operations</c> uses for
    /// <c>ThrottleClusterOptions</c>).
    /// </summary>
    public Dictionary<string, CallerClusterLimits> Clusters { get; } = new(StringComparer.OrdinalIgnoreCase);
}

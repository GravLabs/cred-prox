using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Per-cluster budget overrides; <see langword="null"/> members inherit the caller default.
/// Bound from <c>CredProx:Callers:&lt;id&gt;:Limits:Clusters:&lt;clusterId&gt;</c>.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CallerClusterLimits
{
    /// <summary>Overrides <see cref="CallerLimits.PermitsPerInterval"/>; 0 disables for this cluster.</summary>
    public int? PermitsPerInterval { get; set; }

    /// <summary>Overrides <see cref="CallerLimits.Interval"/>.</summary>
    public TimeSpan? Interval { get; set; }
}

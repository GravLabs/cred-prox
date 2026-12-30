using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Per-cluster resilience overrides; <see langword="null"/> members inherit the default.
/// Bound from <c>CredProx:Resilience:Clusters:&lt;clusterId&gt;</c>.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class ResilienceClusterOptions
{
    /// <summary>Overrides <see cref="ResilienceOptions.AttemptTimeout"/>.</summary>
    public TimeSpan? AttemptTimeout { get; set; }

    /// <summary>Overrides <see cref="ResilienceOptions.MaxRetries"/>.</summary>
    public int? MaxRetries { get; set; }

    /// <summary>Overrides <see cref="ResilienceOptions.RetryBaseDelay"/>.</summary>
    public TimeSpan? RetryBaseDelay { get; set; }

    /// <summary>Overrides <see cref="ResilienceOptions.RetryNonIdempotent"/>.</summary>
    public bool? RetryNonIdempotent { get; set; }

    /// <summary>Overrides <see cref="ResilienceOptions.MaxRetriedBodyBytes"/>.</summary>
    public long? MaxRetriedBodyBytes { get; set; }

    /// <summary>Overrides <see cref="ResilienceOptions.FailureRatio"/>.</summary>
    public double? FailureRatio { get; set; }

    /// <summary>Overrides <see cref="ResilienceOptions.MinimumThroughput"/>.</summary>
    public int? MinimumThroughput { get; set; }

    /// <summary>Overrides <see cref="ResilienceOptions.SamplingDuration"/>.</summary>
    public TimeSpan? SamplingDuration { get; set; }

    /// <summary>Overrides <see cref="ResilienceOptions.BreakDuration"/>.</summary>
    public TimeSpan? BreakDuration { get; set; }
}

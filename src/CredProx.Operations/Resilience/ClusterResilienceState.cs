using Polly;

namespace CredProx;

/// <summary>One cluster's resilience pipelines and effective settings.</summary>
internal sealed class ClusterResilienceState(
    ResiliencePipeline<HttpResponseMessage> retryPipeline,
    ResiliencePipeline<HttpResponseMessage> plainPipeline,
    ClusterResilienceRegistry.Effective effective)
{
    /// <summary>Pipeline with retry (idempotent methods, or all when enabled).</summary>
    public ResiliencePipeline<HttpResponseMessage> RetryPipeline { get; } = retryPipeline;

    /// <summary>Pipeline without retry: timeout and breaker only.</summary>
    public ResiliencePipeline<HttpResponseMessage> PlainPipeline { get; } = plainPipeline;

    /// <summary>The cluster's effective settings.</summary>
    public ClusterResilienceRegistry.Effective Effective { get; } = effective;
}

using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Http.Resilience;
using Microsoft.Extensions.Logging;
using Polly;
using Polly.CircuitBreaker;
using Polly.Timeout;

namespace CredProx;

/// <summary>
/// Per-cluster resilience state, keyed by YARP cluster id: one circuit breaker per
/// cluster, shared by a with-retry and a without-retry pipeline (an open circuit must
/// stop all traffic to the cluster, not just retryable methods). Singleton: the breaker
/// state survives cluster-client recreation. Options are bound once at startup; changing
/// them takes a restart.
/// </summary>
/// <param name="options">Resilience settings, merged per cluster when its pipelines are
/// created; changing them takes a restart.</param>
/// <param name="logger">Logs circuit transitions; names the cluster and durations
/// never request data. Internal type, so this logger is not part of the public surface.</param>
/// <param name="time">The clock the breaker and the retry pipeline follow.</param>
internal sealed class ClusterResilienceRegistry(ResilienceOptions options, ILogger<ClusterResilienceRegistry> logger, TimeProvider time)
{
    private readonly ConcurrentDictionary<string, ClusterResilienceState> _states = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The effective, merged resilience settings for one cluster.</summary>
    internal sealed record Effective(
        TimeSpan AttemptTimeout,
        int MaxRetries,
        TimeSpan RetryBaseDelay,
        bool RetryNonIdempotent,
        long MaxRetriedBodyBytes,
        double FailureRatio,
        int MinimumThroughput,
        TimeSpan SamplingDuration,
        TimeSpan BreakDuration);

    /// <summary>Gets or creates the cluster's pipelines.</summary>
    public ClusterResilienceState GetOrCreate(string clusterId) =>
        _states.GetOrAdd(clusterId, static (id, reg) => reg.CreateState(id), this);

    /// <summary>Merges the defaults with the cluster's overrides.</summary>
    internal Effective GetEffective(string clusterId)
    {
        var c = options.Clusters.TryGetValue(clusterId, out var o) ? o : null;
        return new Effective(
            c?.AttemptTimeout ?? options.AttemptTimeout,
            c?.MaxRetries ?? options.MaxRetries,
            c?.RetryBaseDelay ?? options.RetryBaseDelay,
            c?.RetryNonIdempotent ?? options.RetryNonIdempotent,
            c?.MaxRetriedBodyBytes ?? options.MaxRetriedBodyBytes,
            c?.FailureRatio ?? options.FailureRatio,
            c?.MinimumThroughput ?? options.MinimumThroughput,
            c?.SamplingDuration ?? options.SamplingDuration,
            c?.BreakDuration ?? options.BreakDuration);
    }

    private ClusterResilienceState CreateState(string clusterId)
    {
        var effective = GetEffective(clusterId);
        var clusterTag = new KeyValuePair<string, object?>("credprox.cluster", clusterId);

        // When the breaker opened (UTC ticks, 0 = closed), so the recovery line can name
        // how long the circuit was actually broken AND to recognise the recovery itself:
        // Polly 8.4 fires OnClosed on every successful outcome while closed and its args
        // carry no transition flag, so only the outcome that clears this value is an event.
        long openedAtUtcTicks = 0L;

        // The shared breaker wraps the per-attempt timeout (added first = outermost of
        // the two, inside retry): it sees attempt outcomes INCLUDING per-attempt timeouts
        // as TimeoutRejectedException, which IsTransient counts. A rejection
        // (BrokenCircuitException) is not transient, so retries never hammer an open
        // circuit and the handler answers 503 credprox.upstream_unavailable.
        var breaker = new ResiliencePipelineBuilder<HttpResponseMessage> { TimeProvider = time }
            .AddCircuitBreaker(new HttpCircuitBreakerStrategyOptions
            {
                FailureRatio = effective.FailureRatio,
                MinimumThroughput = effective.MinimumThroughput,
                SamplingDuration = effective.SamplingDuration,
                BreakDuration = effective.BreakDuration,
                ShouldHandle = args =>
                    new ValueTask<bool>(IsTransient(args.Outcome, args.Context.CancellationToken)),
                OnOpened = args =>
                {
                    OperationsDiagnostics.CircuitOpened.Add(1, clusterTag);
                    Interlocked.Exchange(ref openedAtUtcTicks, time.GetUtcNow().Ticks);
                    logger.LogWarning(
                        "CredProx circuit breaker OPENED for cluster '{Cluster}': requests fail fast " +
                        "with 503 upstream_unavailable for {BreakDuration} before the next probe.",
                        clusterId,
                        args.BreakDuration);
                    return default;
                },
                OnHalfOpened = _ =>
                {
                    OperationsDiagnostics.CircuitHalfOpened.Add(1, clusterTag);
                    logger.LogInformation(
                        "CredProx circuit breaker HALF-OPENED for cluster '{Cluster}': " +
                        "one probe attempt may reach the upstream.",
                        clusterId);
                    return default;
                },
                OnClosed = _ =>
                {
                    // Only the outcome that clears the open timestamp is the recovery
                    // transition; the rest are ordinary successes (see above).
                    var openedTicks = Interlocked.Exchange(ref openedAtUtcTicks, 0L);
                    if (openedTicks != 0L)
                    {
                        OperationsDiagnostics.CircuitClosed.Add(1, clusterTag);
                        var brokenFor = time.GetUtcNow() - new DateTimeOffset(openedTicks, TimeSpan.Zero);
                        logger.LogInformation(
                            "CredProx circuit breaker CLOSED for cluster '{Cluster}': the probe succeeded, " +
                            "the circuit was broken for {BrokenDuration}.",
                            clusterId,
                            brokenFor);
                    }

                    return default;
                },
            })
            .Build();

        // 4b: the timeout sits INSIDE the breaker. With the old order (timeout
        // outside) a timed-out attempt surfaced to the breaker as an
        // OperationCanceledException whose token was the timeout's — indistinguishable
        // from caller walk-away at IsTransient — while TimeoutRejectedException was raised
        // outside the breaker and never counted: a sustained slow vendor never opened the
        // circuit. Order is the Polly-native discriminator here (a predicate inside the
        // inner breaker cannot see which token cancelled); caller cancellation still
        // reaches the breaker as a cancellation with the CALLER token cancelled and stays
        // never-counted.
        var plainPipeline = new ResiliencePipelineBuilder<HttpResponseMessage> { TimeProvider = time }
            .AddPipeline(breaker)
            .AddTimeout(new HttpTimeoutStrategyOptions { Timeout = effective.AttemptTimeout })
            .Build();

        // Retry (outermost) → breaker → per-attempt timeout. A timeout gets a fresh
        // attempt budget on each retry and counts once per attempt in the breaker
        // exhausted timeouts surface as 504, and once the breaker is open the next
        // attempt is rejected without reaching the upstream (503). MaxRetries=0 means
        // "no retries": Polly rejects AddRetry with zero attempts, so the retry
        // pipeline is simply the plain one.
        var retryPipeline = effective.MaxRetries == 0
            ? plainPipeline
            : new ResiliencePipelineBuilder<HttpResponseMessage> { TimeProvider = time }
                .AddRetry(new HttpRetryStrategyOptions
                {
                    MaxRetryAttempts = effective.MaxRetries,
                    Delay = effective.RetryBaseDelay,
                    BackoffType = DelayBackoffType.Exponential,
                    UseJitter = true,
                    ShouldHandle = args =>
                        new ValueTask<bool>(IsTransient(args.Outcome, args.Context.CancellationToken)
                            // A vendor delay past the attempt timeout is not waited out: the
                            // retry would sleep past the timer's range, so the response passes
                            // through instead (the delay generator refuses it too).
                            && !(args.Outcome.Result?.Headers.RetryAfter?.Delta
                                > effective.AttemptTimeout)),
                    DelayGenerator = args =>
                    {
                        // A vendor Retry-After drives the delay but must not outlive the
                        // attempt timeout: a long header would otherwise hold the throttle
                        // permit while YARP's activity timeout fires first, and a value
                        // past the timer's range throws. Above the timeout the 503 passes
                        // through instead of sleeping.
                        var delay = args.Outcome.Result?.Headers.RetryAfter?.Delta
                            ?? effective.RetryBaseDelay;
                        return new ValueTask<TimeSpan?>(delay > effective.AttemptTimeout ? null : delay);
                    },
                    OnRetry = _ =>
                    {
                        OperationsDiagnostics.ResilienceRetries.Add(1, clusterTag);
                        return default;
                    },
                })
                .AddPipeline(breaker)
                .AddTimeout(new HttpTimeoutStrategyOptions { Timeout = effective.AttemptTimeout })
                .Build();

        return new ClusterResilienceState(retryPipeline, plainPipeline, effective);
    }

    /// <summary>
    /// Transient for retry and breaker accounting: transport failures, attempt timeouts
    /// and 408/5xx. Caller cancellation is never transient. Vendor 429 is deliberately
    /// excluded — the throttle's cluster pause owns it; retrying it would hammer a vendor
    /// that just asked to be slowed down.
    /// </summary>
    internal static bool IsTransient(Outcome<HttpResponseMessage> outcome, CancellationToken cancellationToken) =>
        outcome.Exception switch
        {
            HttpRequestException => true,
            TimeoutRejectedException => true,
            OperationCanceledException when !cancellationToken.IsCancellationRequested => true,
            null => outcome.Result is { } response && IsTransientStatus(response.StatusCode),
            _ => false,
        };

    private static bool IsTransientStatus(HttpStatusCode status) =>
        status is HttpStatusCode.RequestTimeout
            or HttpStatusCode.InternalServerError
            or HttpStatusCode.BadGateway
            or HttpStatusCode.ServiceUnavailable
            or HttpStatusCode.GatewayTimeout;
}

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

using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.Logging;
using System.Threading.RateLimiting;
using Yarp.ReverseProxy.Model;

namespace CredProx;

/// <summary>
/// Per-cluster outbound throttle as a <see cref="DelegatingHandler"/>:
/// a queued request
/// waits for a permit up to <c>MaxQueueWait</c>; a full queue or an exceeded wait gets
/// <c>429</c> with <c>Retry-After</c> and the <c>credprox.throttled</c> problem code.
/// A vendor <c>429</c> carrying <c>Retry-After</c> pauses that duration (capped at
/// <c>MaxPause</c>); the vendor's own 429 still passes through to its caller untouched.
/// The pause covers the request's (credential, partition) scope when the request has an
/// admitted partition, so one partition's vendor throttle does not deny the others; without
/// a partition it covers the cluster's unpartitioned traffic, which shares one vendor quota.
/// </summary>
/// <remarks>
/// The permit is held until the upstream response headers arrive — streaming the response
/// body does not hold a permit. The handler sits outside the resilience adapter, so one
/// permit covers every retry attempt of one caller request.
/// </remarks>
internal sealed class ThrottleHandler(
    DelegatingHandler inner,
    ClusterThrottleState state,
    string clusterId,
    TimeProvider time,
    ILogger<ThrottleHandler>? logger = null) : DelegatingHandler(inner)
{
    private readonly ClusterThrottleRegistry.Effective _effective = state.Effective;
    private readonly KeyValuePair<string, object?> _clusterTag = new("credprox.cluster", clusterId);

    // The core stashes the per-request state on the outbound message under this name.
    private static readonly HttpRequestOptionsKey<CredProxRequestState> RequestStateKey = new("CredProx.RequestState");

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        // 1. Vendor pause: wait it out while the total wait stays inside the queue-wait
        // bound; reject only when the pause (or an extension of it) outlasts that bound.
        var scope = PauseScope(request);
        var remaining = state.PauseRemaining(time, scope);
        if (remaining > TimeSpan.Zero)
        {
            // the pause waiters are bounded by their own named limit
            // QueueLimit never counted them because they wait before the limiter.
            if (!state.TryEnterPauseWaiters(_effective.MaxPauseWaiters))
            {
                logger?.LogWarning(
                    "Cluster '{Cluster}': a request waiting out the vendor pause was refused, the pause-waiter bound of {Max} was full; retry after {RetryAfter}.",
                    clusterId, _effective.MaxPauseWaiters, remaining);
                return Rejected(remaining);
            }

            try
            {
                return await WaitOutPauseAsync(state, request, scope, remaining, time, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                state.LeavePauseWaiters();
            }
        }

        return await SendPermittedAsync(request, scope, cancellationToken).ConfigureAwait(false);
    }

    // The pause scope: the route's credential and the admitted partition, or null for the
    // cluster-wide pause. Credential names are configuration keys and cannot hold ':', so the
    // pair cannot collide with another pair.
    private static string? PauseScope(HttpRequestMessage request)
    {
        if (!request.Options.TryGetValue(RequestStateKey, out var requestState))
        {
            return null;
        }

        string? credential = null;
        requestState.HttpContext.Features.Get<IReverseProxyFeature>()?.Route?.Config?.Metadata?
            .TryGetValue(CredProxMetadata.Credential, out credential);
        if (requestState.Partition is { } partition)
        {
            return $"{credential}:{partition}";
        }

        // Unpartitioned: scope by the credential alone, so one credential's vendor 429
        // pause does not stop the others on the cluster. The "c:" prefix keeps the
        // pair shape unambiguous against the partitioned form.
        return credential is null ? null : $"c:{credential}";
    }

    private async Task<HttpResponseMessage> WaitOutPauseAsync(
        ClusterThrottleState state, HttpRequestMessage request, string? scope, TimeSpan remaining, TimeProvider time,
        CancellationToken cancellationToken)
    {
        var entry = time.GetUtcNow();
        var budget = _effective.MaxQueueWait;
        // Saturate instead of throwing: a wait bound reaching past the end of the clock
        // simply means there is no practical deadline. The loop check adds the pause
        // remainder to the current time, which stays representable (now + remaining is
        // the pause end, which exists by definition).
        var deadline = budget >= DateTimeOffset.MaxValue - entry
            ? DateTimeOffset.MaxValue
            : entry + budget;

        while (remaining > TimeSpan.Zero)
        {
            if (time.GetUtcNow() + remaining > deadline)
            {
                return Rejected(remaining);
            }

            // Delay whole milliseconds rounded up: a wake a fraction of a millisecond
            // early is normal (timer rounding), and the loop re-checks. The 1 ms floor
            // is what keeps the re-check from busy-turning on a sub-millisecond residual.
            var slice = TimeSpan.FromMilliseconds(Math.Max(1, Math.Ceiling(remaining.TotalMilliseconds)));
            await Task.Delay(slice, time, cancellationToken).ConfigureAwait(false);
            remaining = state.PauseRemaining(time, scope);
        }

        // The pause already spent part of the MaxQueueWait bound: the limiter queue gets
        // only what is left, so the total wait never exceeds the bound. With no practical
        // deadline the full bound applies. A pause that ended right at the deadline leaves
        // nothing to queue for, but a permit that is free right now is still taken: the
        // request has waited exactly its bound, not past it.
        var queueWait = deadline == DateTimeOffset.MaxValue ? budget : deadline - time.GetUtcNow();
        return await SendPermittedAsync(request, scope, queueWait, queueAtAll: queueWait > TimeSpan.Zero, cancellationToken)
            .ConfigureAwait(false);
    }

    private Task<HttpResponseMessage> SendPermittedAsync(
        HttpRequestMessage request, string? scope, CancellationToken cancellationToken) =>
        SendPermittedAsync(request, scope, _effective.MaxQueueWait, queueAtAll: true, cancellationToken);

    private async Task<HttpResponseMessage> SendPermittedAsync(
        HttpRequestMessage request, string? scope, TimeSpan queueWait, bool queueAtAll, CancellationToken cancellationToken)
    {
        // 2. Permit: the limiters' own queues are count-bounded; the wait is time-bounded
        // here so "queue full or wait exceeded" both answer 429.
        RateLimitLease? lease = null;
        if (state.Limiter is { } limiter && !queueAtAll)
        {
            lease = limiter.AttemptAcquire(1);
        }
        else if (state.Limiter is { } queued)
        {
            using var timeout = new CancellationTokenSource(queueWait, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
            try
            {
                lease = await queued.AcquireAsync(1, linked.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return Rejected(_effective.MaxQueueWait);
            }
        }

        try
        {
            if (lease is not null && !lease.IsAcquired)
            {
                var retryAfter = lease.TryGetMetadata(MetadataName.RetryAfter, out TimeSpan advertised)
                    ? advertised
                    : TimeSpan.FromSeconds(1);
                return Rejected(retryAfter);
            }

            var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);

            // 3. Vendor throttle: pause the request's scope for the advertised duration.
            if (_effective.PauseOnVendorThrottle && response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                var pause = ParseRetryAfter(response.Headers.RetryAfter, time);
                if (pause is { } duration && duration > TimeSpan.Zero)
                {
                    if (duration > _effective.MaxPause)
                    {
                        duration = _effective.MaxPause;
                    }

                    state.PauseUntil(time.GetUtcNow() + duration, scope);
                    OperationsDiagnostics.ThrottlePauses.Add(1, _clusterTag);
                }
            }

            return response;
        }
        finally
        {
            lease?.Dispose();
        }
    }

    private HttpResponseMessage Rejected(TimeSpan retryAfter)
    {
        OperationsDiagnostics.ThrottleRejections.Add(1, _clusterTag);

        return CredProxProblemResponses.CreateResponse(
            429,
            "credprox.throttled",
            "The outbound call to this destination is throttled. Try again later.",
            retryAfter);
    }

    private static TimeSpan? ParseRetryAfter(RetryConditionHeaderValue? value, TimeProvider time)
    {
        if (value is null)
        {
            return null;
        }

        if (value.Delta is { } delta)
        {
            return delta;
        }

        if (value.Date is { } date)
        {
            var until = date - time.GetUtcNow();
            return until > TimeSpan.Zero ? until : TimeSpan.Zero;
        }

        return null;
    }
}

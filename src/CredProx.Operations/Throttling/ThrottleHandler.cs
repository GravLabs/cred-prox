using System.Net;
using System.Net.Http.Headers;
using Microsoft.Extensions.Logging;
using System.Threading.RateLimiting;

namespace CredProx;

/// <summary>
/// Per-cluster outbound throttle as a <see cref="DelegatingHandler"/>:
/// a queued request
/// waits for a permit up to <c>MaxQueueWait</c>; a full queue or an exceeded wait gets
/// <c>429</c> with <c>Retry-After</c> and the <c>credprox.throttled</c> problem code.
/// A vendor <c>429</c> carrying <c>Retry-After</c> pauses the whole cluster for that
/// duration (capped at <c>MaxPause</c>); the vendor's own 429 still passes through to
/// its caller untouched.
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

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        // 1. Vendor pause: wait it out while the total wait stays inside the queue-wait
        //    bound; reject only when the pause (or an extension of it) outlasts that bound.
        var remaining = state.PauseRemaining(time);
        if (remaining > TimeSpan.Zero)
        {
            // the pause waiters are bounded by their own named limit;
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
                return await WaitOutPauseAsync(state, request, remaining, time, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                state.LeavePauseWaiters();
            }
        }

        return await SendPermittedAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private async Task<HttpResponseMessage> WaitOutPauseAsync(
        ClusterThrottleState state, HttpRequestMessage request, TimeSpan remaining, TimeProvider time,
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
            remaining = state.PauseRemaining(time);
        }

        return await SendPermittedAsync(request, cancellationToken).ConfigureAwait(false);
    }

    private async Task<HttpResponseMessage> SendPermittedAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        // 2. Permit: the limiters' own queues are count-bounded; the wait is time-bounded
        //    here so "queue full or wait exceeded" both answer 429 (§3.4).
        RateLimitLease? lease = null;
        if (state.Limiter is { } limiter)
        {
            using var timeout = new CancellationTokenSource(_effective.MaxQueueWait, time);
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeout.Token);
            try
            {
                lease = await limiter.AcquireAsync(1, linked.Token).ConfigureAwait(false);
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

            // 3. Vendor throttle: pause the cluster for the advertised duration.
            if (_effective.PauseOnVendorThrottle && response.StatusCode == HttpStatusCode.TooManyRequests)
            {
                var pause = ParseRetryAfter(response.Headers.RetryAfter, time);
                if (pause is { } duration && duration > TimeSpan.Zero)
                {
                    if (duration > _effective.MaxPause)
                    {
                        duration = _effective.MaxPause;
                    }

                    state.PauseUntil(time.GetUtcNow() + duration);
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

        var seconds = (long)Math.Ceiling(retryAfter.TotalSeconds);
        if (seconds < 1)
        {
            seconds = 1;
        }

        var response = CredProxProblemResponses.CreateResponse(
            429,
            "credprox.throttled",
            "The outbound call to this destination is throttled. Try again later.");
        response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(seconds));
        return response;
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

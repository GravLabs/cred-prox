using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Net;
using System.Text;
using System.Text.Json;
using CredProx;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// "Resilience" row: retry for idempotent methods only (POST never unless enabled,
/// streamed or over-cap bodies never), a per-attempt timeout, and a per-cluster circuit
/// breaker that opens on the failure threshold, answers 503
/// <c>credprox.upstream_unavailable</c> without reaching the upstream, and half-opens
/// after the break duration.
/// </summary>
public sealed class ResilienceHandlerTests
{
    private static ResilienceOptions Fast(Action<ResilienceOptions>? tweak = null)
    {
        var options = new ResilienceOptions
        {
            MaxRetries = 3,
            RetryBaseDelay = TimeSpan.Zero,
            AttemptTimeout = TimeSpan.FromSeconds(5),
            SamplingDuration = TimeSpan.FromMinutes(1),
            BreakDuration = TimeSpan.FromSeconds(30),

            // High enough that retry tests never trip the breaker; breaker tests lower it.
            MinimumThroughput = 100,
            FailureRatio = 1.0,
        };
        tweak?.Invoke(options);
        return options;
    }

    private static CredProxResilienceHandler MakeHandler(
        ResilienceOptions options,
        HttpMessageHandler tail,
        string clusterId = "cluster-a")
    {
        var registry = new ClusterResilienceRegistry(options, NullLogger<ClusterResilienceRegistry>.Instance, TimeProvider.System);
        return new CredProxResilienceHandler(new TailHandler(tail), registry.GetOrCreate(clusterId));
    }

    private static CredProxResilienceHandler MakeHandler(
        ResilienceOptions options,
        HttpMessageHandler tail,
        ClusterResilienceRegistry registry,
        string clusterId) =>
        new(new TailHandler(tail), registry.GetOrCreate(clusterId));

    private sealed class TailHandler(HttpMessageHandler inner) : DelegatingHandler
    {
        private readonly HttpMessageInvoker _invoker = new(inner);

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            _invoker.SendAsync(request, cancellationToken);
    }

    private static async Task<string> ReadProblemCodeAsync(HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return document.RootElement.GetProperty("extensions").GetProperty("code").GetString()!;
    }

    // - retry ----

    [Fact]
    public async Task Get_TransientFailures_RetriedUntilSuccess()
    {
        var inner = new StubHttpHandler((_, index) =>
            new HttpResponseMessage(index < 2 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK));
        using var client = new HttpClient(MakeHandler(Fast(), inner));

        var response = await client.GetAsync("https://vendor.example/api");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(3, inner.Requests.Count);
    }

    [Fact]
    public async Task Get_TransportException_RetriedUntilSuccess()
    {
        var index = 0;
        var inner = new StubHttpHandler((_, _) =>
            Interlocked.Increment(ref index) == 1
                ? throw new HttpRequestException("connection reset")
                : new HttpResponseMessage(HttpStatusCode.OK));
        using var client = new HttpClient(MakeHandler(Fast(), inner));

        var response = await client.GetAsync("https://vendor.example/api");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, inner.Requests.Count);
    }

    [Fact]
    public async Task Post_NotRetriedByDefault()
    {
        var inner = new StubHttpHandler(HttpStatusCode.ServiceUnavailable, "down");
        using var client = new HttpClient(MakeHandler(Fast(), inner));

        var response = await client.PostAsync("https://vendor.example/api", new StringContent("payload"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Single(inner.Requests);
    }

    [Fact]
    public async Task LongRetryAfter_PassesThe503Through_InsteadOfSleeping()
    {
        var time = new FakeTimeProvider();
        var started = time.GetUtcNow();
        var calls = 0;
        var inner = new StubHttpHandler((_, _) =>
        {
            Interlocked.Increment(ref calls);
            var response = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            response.Headers.RetryAfter =
                new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(3600));
            return response;
        });
        var registry = new ClusterResilienceRegistry(
            Fast(o => o.MaxRetries = 1), NullLogger<ClusterResilienceRegistry>.Instance, time);
        using var client = new HttpClient(MakeHandler(Fast(o => o.MaxRetries = 1), inner, registry, "cluster-a"));

        var response = await client.GetAsync("https://vendor.example/api");

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal(1, calls);
        Assert.Equal(started, time.GetUtcNow()); // the 3600 s header never slept
    }

    [Fact]
    public async Task Post_WithRetryEnabled_BodyIsBufferedAndReplayed()
    {
        var inner = new StubHttpHandler((_, index) =>
            new HttpResponseMessage(index == 0 ? HttpStatusCode.ServiceUnavailable : HttpStatusCode.OK));
        using var client = new HttpClient(MakeHandler(Fast(o => o.RetryNonIdempotent = true), inner));

        var response = await client.PostAsync(
            "https://vendor.example/api",
            new StringContent("payload", Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, inner.Requests.Count);
        Assert.Equal("payload", inner.Body(0));
        Assert.Equal("payload", inner.Body(1)); // the clone carried the buffered body
    }

    [Fact]
    public async Task StreamedBody_NeverRetried()
    {
        var inner = new StubHttpHandler(HttpStatusCode.ServiceUnavailable, "down");
        using var client = new HttpClient(MakeHandler(Fast(o => o.RetryNonIdempotent = true), inner));

        var content = new StreamContent(new ForwardOnlyStream(new MemoryStream("streamed"u8.ToArray())));
        var response = await client.PostAsync("https://vendor.example/api", content);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Single(inner.Requests); // unknown length: never buffered, never retried
    }

    [Fact]
    public async Task OverCapBody_NotRetried()
    {
        var inner = new StubHttpHandler(HttpStatusCode.ServiceUnavailable, "down");
        using var client = new HttpClient(MakeHandler(
            Fast(o =>
            {
                o.RetryNonIdempotent = true;
                o.MaxRetriedBodyBytes = 10;
            }),
            inner));

        var response = await client.PostAsync("https://vendor.example/api", new StringContent("0123456789ABCDEF"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Single(inner.Requests);
    }

    [Fact]
    public async Task TooManyRequests_IsNotRetried()
    {
        var inner = new StubHttpHandler(HttpStatusCode.TooManyRequests, "slow down");
        using var client = new HttpClient(MakeHandler(Fast(), inner));

        var response = await client.GetAsync("https://vendor.example/api");

        // The throttle's vendor pause owns 429; retrying it would hammer the vendor.
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        Assert.Single(inner.Requests);
    }

    [Fact]
    public async Task CallerCancellation_IsNotRetried()
    {
        using var cts = new CancellationTokenSource();
        var inner = new StubHttpHandler((_, _) =>
        {
            cts.Cancel();
            throw new OperationCanceledException(cts.Token);
        });
        using var client = new HttpClient(MakeHandler(Fast(), inner));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.GetAsync("https://vendor.example/api", cts.Token));
        Assert.Single(inner.Requests);
    }

    // - attempt timeout ----

    [Fact]
    public async Task AttemptTimeout_ExhaustedAnswers504()
    {
        var inner = new DelayingHandler(TimeSpan.FromSeconds(2));
        using var client = new HttpClient(MakeHandler(
            Fast(o =>
            {
                o.AttemptTimeout = TimeSpan.FromMilliseconds(200);
                o.MaxRetries = 0;
            }),
            inner));

        var response = await client.GetAsync("https://vendor.example/api");

        Assert.Equal(HttpStatusCode.GatewayTimeout, response.StatusCode);
        Assert.Equal("credprox.upstream_timeout", await ReadProblemCodeAsync(response));
    }

    private sealed class DelayingHandler(TimeSpan delay) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    // - circuit breaker ----

    private static ResilienceOptions BreakerOptions(string breakDuration = "00:00:00.500") => Fast(o =>
    {
        o.MaxRetries = 0;
        o.MinimumThroughput = 2;
        o.FailureRatio = 1.0;
        o.SamplingDuration = TimeSpan.FromMinutes(1);
        o.BreakDuration = TimeSpan.Parse(breakDuration);
    });

    [Fact]
    public async Task CircuitOpens_AfterFailureThreshold_Answers503WithoutReachingUpstream()
    {
        var inner = new StubHttpHandler(HttpStatusCode.InternalServerError, "boom");
        using var client = new HttpClient(MakeHandler(BreakerOptions(breakDuration: "00:00:30"), inner));

        Assert.Equal(HttpStatusCode.InternalServerError, (await client.GetAsync("https://vendor.example/api")).StatusCode);
        Assert.Equal(HttpStatusCode.InternalServerError, (await client.GetAsync("https://vendor.example/api")).StatusCode);

        var rejected = await client.GetAsync("https://vendor.example/api");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, rejected.StatusCode);
        Assert.Equal("credprox.upstream_unavailable", await ReadProblemCodeAsync(rejected));
        Assert.Equal(2, inner.Requests.Count); // the open circuit never touched the upstream
    }

    [Fact]
    public async Task CircuitHalfOpens_ClosesAfterSuccessfulProbe()
    {
        var index = 0;
        var inner = new StubHttpHandler((_, _) =>
            new HttpResponseMessage(Interlocked.Increment(ref index) <= 2
                ? HttpStatusCode.InternalServerError
                : HttpStatusCode.OK));
        using var client = new HttpClient(MakeHandler(BreakerOptions(), inner));

        await client.GetAsync("https://vendor.example/api");
        await client.GetAsync("https://vendor.example/api");

        // Open: rejected without reaching upstream.
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("https://vendor.example/api")).StatusCode);
        Assert.Equal(2, inner.Requests.Count);

        await Task.Delay(TimeSpan.FromSeconds(1.2)); // past the 500ms break: half-open probe

        var probe = await client.GetAsync("https://vendor.example/api");
        Assert.Equal(HttpStatusCode.OK, probe.StatusCode); // the probe reached the upstream and closed the circuit

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("https://vendor.example/api")).StatusCode);
    }

    [Fact]
    public async Task Circuit_IsPerCluster()
    {
        var options = BreakerOptions(breakDuration: "00:00:30");
        var registry = new ClusterResilienceRegistry(options, NullLogger<ClusterResilienceRegistry>.Instance, TimeProvider.System);

        var failing = new StubHttpHandler(HttpStatusCode.InternalServerError, "boom");
        using var clientA = new HttpClient(MakeHandler(options, failing, registry, "cluster-a"));
        using var clientB = new HttpClient(MakeHandler(
            options,
            new StubHttpHandler(HttpStatusCode.OK, "fine"),
            registry,
            "cluster-b"));

        await clientA.GetAsync("https://vendor.example/a");
        await clientA.GetAsync("https://vendor.example/a");
        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            (await clientA.GetAsync("https://vendor.example/a")).StatusCode);

        // cluster-b's breaker is a separate state: unaffected by cluster-a's outage.
        Assert.Equal(HttpStatusCode.OK, (await clientB.GetAsync("https://vendor.example/b")).StatusCode);
    }

    [Fact]
    public async Task SuccessesDoNotOpenTheCircuit()
    {
        var inner = new StubHttpHandler(HttpStatusCode.OK, "fine");
        using var client = new HttpClient(MakeHandler(BreakerOptions(breakDuration: "00:00:30"), inner));

        for (var i = 0; i < 10; i++)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("https://vendor.example/api")).StatusCode);
        }
    }

    // - 4b: attempt timeouts are breaker failures ----

    /// <summary>A vendor that accepts the request and never answers: every attempt times out.</summary>
    private sealed class SlowVendorTail : HttpMessageHandler
    {
        private int _reached;

        public int Reached => Volatile.Read(ref _reached);

        protected override async Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _reached);
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken).ConfigureAwait(false);
            return new HttpResponseMessage(HttpStatusCode.OK); // unreachable: the attempt timeout always wins
        }
    }

    [Fact]
    public async Task CircuitOpens_AttemptTimeoutsCountAsFailures()
    {
        var options = BreakerOptions(breakDuration: "00:00:30");
        options.AttemptTimeout = TimeSpan.FromMilliseconds(150);
        var inner = new SlowVendorTail();
        using var client = new HttpClient(MakeHandler(options, inner));

        Assert.Equal(HttpStatusCode.GatewayTimeout, (await client.GetAsync("https://vendor.example/api")).StatusCode);
        Assert.Equal(HttpStatusCode.GatewayTimeout, (await client.GetAsync("https://vendor.example/api")).StatusCode);

        var rejected = await client.GetAsync("https://vendor.example/api");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, rejected.StatusCode);
        Assert.Equal("credprox.upstream_unavailable", await ReadProblemCodeAsync(rejected));
        Assert.Equal(2, inner.Reached); // the sustained slow vendor opened the circuit
    }

    [Fact]
    public async Task AttemptTimeoutsWithRetry_CountsPerAttempt_NeverHammersOpenCircuit()
    {
        var options = BreakerOptions(breakDuration: "00:00:30");
        options.AttemptTimeout = TimeSpan.FromMilliseconds(150);
        options.MaxRetries = 1; // RetryBaseDelay is already Zero from Fast
        options.MinimumThroughput = 3;
        var inner = new SlowVendorTail();
        using var client = new HttpClient(MakeHandler(options, inner));

        // Request 1: two attempts, both timed out — two breaker failures, threshold not met.
        Assert.Equal(HttpStatusCode.GatewayTimeout, (await client.GetAsync("https://vendor.example/api")).StatusCode);
        Assert.Equal(2, inner.Reached);

        // Request 2: the third timed-out attempt opens the breaker mid-request; the retry that
        // follows is rejected by the open circuit without reaching the upstream → 503.
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("https://vendor.example/api")).StatusCode);
        Assert.Equal(3, inner.Reached);

        // Request 3: the circuit is open for 30 s — no attempt, the vendor stays untouched.
        Assert.Equal(HttpStatusCode.ServiceUnavailable, (await client.GetAsync("https://vendor.example/api")).StatusCode);
        Assert.Equal(3, inner.Reached);
    }

    [Fact]
    public async Task CallerCancellationMidAttempt_IsNotCountedOrRetried()
    {
        // Two walk-aways, each on its own token (reusing one cancelled token would short-circuit
        // HttpClient before the handler ran). The third caller must be served: if a walk-away
        // had counted as a breaker failure, MinimumThroughput=2 would already have opened the
        // circuit and this would answer 503.
        using var cts1 = new CancellationTokenSource();
        using var cts2 = new CancellationTokenSource();
        var index = 0;
        var inner = new StubHttpHandler((_, _) =>
        {
            switch (Interlocked.Increment(ref index))
            {
                case 1:
                    cts1.Cancel();
                    throw new OperationCanceledException(cts1.Token);
                case 2:
                    cts2.Cancel();
                    throw new OperationCanceledException(cts2.Token);
                default:
                    return new HttpResponseMessage(HttpStatusCode.OK);
            }
        });
        var options = BreakerOptions(breakDuration: "00:00:30");
        options.AttemptTimeout = TimeSpan.FromSeconds(5); // the timeout is never the reason here
        using var client = new HttpClient(MakeHandler(options, inner));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.GetAsync("https://vendor.example/api", cts1.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.GetAsync("https://vendor.example/api", cts2.Token));

        Assert.Equal(
            HttpStatusCode.OK,
            (await client.GetAsync("https://vendor.example/api", CancellationToken.None)).StatusCode);
        Assert.Equal(3, inner.Requests.Count); // one attempt each; cancellation is never retried
    }

    // - 4b: breaker transitions are operator-visible ----

    [Fact]
    public async Task CircuitBreakerTransitions_AreLoggedWithClusterAndDuration()
    {
        var factory = new CapturingLoggerFactory();
        var options = BreakerOptions(); // 500 ms break, MinimumThroughput 2
        var registry = new ClusterResilienceRegistry(
            options, factory.CreateLogger<ClusterResilienceRegistry>(), TimeProvider.System);
        var index = 0;
        var inner = new StubHttpHandler((_, _) =>
            new HttpResponseMessage(Interlocked.Increment(ref index) <= 2
                ? HttpStatusCode.InternalServerError
                : HttpStatusCode.OK));
        using var client = new HttpClient(MakeHandler(options, inner, registry, "cluster-a"));

        await client.GetAsync("https://vendor.example/api");
        await client.GetAsync("https://vendor.example/api");
        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            (await client.GetAsync("https://vendor.example/api")).StatusCode); // open

        await Task.Delay(TimeSpan.FromSeconds(1.2)); // past the 500 ms break: half-open probe

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("https://vendor.example/api")).StatusCode);

        // Opened: the one line an operator alerts on — Warning, names the cluster and
        // the break duration. Half-open and close: Information, same cluster naming.
        Assert.Contains(factory.Entries, e =>
            e.Level == LogLevel.Warning
            && e.Message.Contains("OPENED", StringComparison.Ordinal)
            && e.Message.Contains("cluster-a", StringComparison.Ordinal)
            && e.Message.Contains("00:00:00.5", StringComparison.Ordinal));
        // (4c) full-message pin: the second fragment is the operator guidance ("one
        // probe attempt may reach the upstream") - a fragment-only Contains stays green
        // while the mutation empties it, which is how the fold's String class survived.
        Assert.Contains(factory.Entries, e =>
            e.Level == LogLevel.Information
            && e.Message == "CredProx circuit breaker HALF-OPENED for cluster 'cluster-a': one probe attempt may reach the upstream.");
        Assert.Contains(factory.Entries, e =>
            e.Level == LogLevel.Information
            && e.Message.Contains("CLOSED", StringComparison.Ordinal)
            && e.Message.Contains("cluster-a", StringComparison.Ordinal)
            && e.Message.Contains("broken for", StringComparison.Ordinal));
        // Exactly the three transition lines — successes while closed are not events
        // ("breaker OPENED" excludes the HALF-OPENED line by its prefix).
        Assert.Single(factory.Entries, e => e.Message.Contains("breaker OPENED", StringComparison.Ordinal));
        Assert.Single(factory.Entries, e => e.Message.Contains("breaker HALF-OPENED", StringComparison.Ordinal));
        Assert.Single(factory.Entries, e => e.Message.Contains("breaker CLOSED", StringComparison.Ordinal));
    }

    [Fact]
    public async Task CircuitBreakerTransitions_IncrementClusterTaggedCounters()
    {
        const string Cluster = "cluster-counters"; // unique: only this cell's measurements carry it
        var sums = new ConcurrentDictionary<string, long>();
        using var listener = new MeterListener();
        listener.SetMeasurementEventCallback<long>((instrument, measurement, tags, state) =>
        {
            var tagged = false;
            foreach (var tag in tags)
            {
                if (tag.Key == "credprox.cluster" && Equals(tag.Value, Cluster))
                {
                    tagged = true;
                }
            }

            if (tagged && instrument.Name.StartsWith("credprox.resilience.circuit", StringComparison.Ordinal))
            {
                sums.AddOrUpdate(instrument.Name, measurement, (_, v) => v + measurement);
            }
        });
        listener.EnableMeasurementEvents(OperationsDiagnostics.CircuitOpened);
        listener.EnableMeasurementEvents(OperationsDiagnostics.CircuitHalfOpened);
        listener.EnableMeasurementEvents(OperationsDiagnostics.CircuitClosed);

        var options = BreakerOptions(breakDuration: "00:00:30"); // 30 s: open and stay open
        var inner = new StubHttpHandler(HttpStatusCode.InternalServerError, "boom");
        var registry = new ClusterResilienceRegistry(
            options, NullLogger<ClusterResilienceRegistry>.Instance, TimeProvider.System);
        using var client = new HttpClient(MakeHandler(options, inner, registry, Cluster));

        await client.GetAsync("https://vendor.example/api");
        await client.GetAsync("https://vendor.example/api");
        Assert.Equal(
            HttpStatusCode.ServiceUnavailable,
            (await client.GetAsync("https://vendor.example/api")).StatusCode);

        Assert.Equal(1L, sums.GetValueOrDefault("credprox.resilience.circuit_opened"));
        Assert.Equal(0L, sums.GetValueOrDefault("credprox.resilience.circuit_half_opened")); // no probe within 30 s
        Assert.Equal(0L, sums.GetValueOrDefault("credprox.resilience.circuit_closed"));
        // The two new instruments exist under their committed names (soak/gates read these):
        Assert.Equal("credprox.resilience.circuit_half_opened", OperationsDiagnostics.CircuitHalfOpened.Name);
        Assert.Equal("credprox.resilience.circuit_closed", OperationsDiagnostics.CircuitClosed.Name);
    }
}

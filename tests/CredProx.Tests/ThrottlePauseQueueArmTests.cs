using System.Net;
using System.Text.Json;
using CredProx;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The limiter step after a vendor pause has been waited out: with no practical deadline the
/// request queues for the full <c>MaxQueueWait</c>; with a pause that ends exactly at the
/// deadline nothing is left to queue for, so only a permit that is free right now is taken
/// and otherwise the limiter's own 429 answers at once. Exact timers (plain
/// <see cref="FakeTimeProvider"/>) put the pause end precisely on the deadline.
/// </summary>
public sealed class ThrottlePauseQueueArmTests
{
    private const string Cluster = "cluster-a";

    [Fact]
    public async Task NoDeadline_PauseThenExhaustedWindow_WaitsOutThePauseAndQueuesForTheNextWindow()
    {
        // A one-day bound from a minute before the clock's end saturates the deadline at
        // DateTimeOffset.MaxValue. After the 2 s pause the window's only permit is spent, so
        // the request must queue with the full bound and be forwarded when the window rolls
        // at 10 s, not be refused at the end of the pause.
        var time = new FakeTimeProvider();
        time.SetUtcNow(DateTimeOffset.MaxValue - TimeSpan.FromMinutes(1));
        var (handler, registry, transport) = MakeHandler(WindowOptions(TimeSpan.FromDays(1)), time);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("https://vendor.example/api")).StatusCode); // spends the window's permit

        var start = time.GetUtcNow();
        registry.GetOrCreate(Cluster).PauseUntil(start + TimeSpan.FromSeconds(2));
        var request = client.GetAsync("https://vendor.example/api");
        await AdvanceUntilAsync(time, request, start + TimeSpan.FromSeconds(15));

        var response = await request;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, transport.Arrivals);
        Assert.True(
            time.GetUtcNow() >= start + TimeSpan.FromSeconds(10),
            $"forwarded at +{time.GetUtcNow() - start}, before the window rolled at +10 s.");
    }

    [Fact]
    public async Task PauseEndingExactlyAtTheDeadline_WithAFreePermit_IsForwarded()
    {
        var time = new FakeTimeProvider();
        var (handler, registry, transport) = MakeHandler(WindowOptions(TimeSpan.FromSeconds(2)), time);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };

        var start = time.GetUtcNow();
        registry.GetOrCreate(Cluster).PauseUntil(start + TimeSpan.FromSeconds(2));
        var request = client.GetAsync("https://vendor.example/api");
        var response = await AdvanceToThenAwaitAsync(time, request, start + TimeSpan.FromSeconds(2));

        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            Assert.Fail($"answered 429 ({await ReadProblemCodeAsync(response)}) although a permit was free at the deadline.");
        }

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(1, transport.Arrivals);
    }

    [Fact]
    public async Task PauseEndingExactlyAtTheDeadline_WithNoFreePermit_IsRejectedWithoutQueueing()
    {
        // The window's permit is spent at 0 s and the window rolls at 10 s. The pause ends
        // at 2 s, exactly the 2 s bound: the request is answered there with the limiter's
        // own Retry-After (8 s to the next window), without any further time passing.
        var time = new FakeTimeProvider();
        var (handler, registry, transport) = MakeHandler(WindowOptions(TimeSpan.FromSeconds(2)), time);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("https://vendor.example/api")).StatusCode); // spends the window's permit

        var start = time.GetUtcNow();
        registry.GetOrCreate(Cluster).PauseUntil(start + TimeSpan.FromSeconds(2));
        var request = client.GetAsync("https://vendor.example/api");
        var response = await AdvanceToThenAwaitAsync(time, request, start + TimeSpan.FromSeconds(2));

        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        Assert.Equal("credprox.throttled", await ReadProblemCodeAsync(response));
        Assert.Equal(TimeSpan.FromSeconds(8), response.Headers.RetryAfter?.Delta);
        Assert.Equal(1, transport.Arrivals);
        Assert.Equal(start + TimeSpan.FromSeconds(2), time.GetUtcNow());
    }

    [Fact]
    public async Task PauseWaiterSlot_IsReleasedOnceThePauseIsWaitedOut()
    {
        // One pause-waiter slot: a second pause after the first was waited out must find the
        // slot free again, not refused as if the first waiter still held it.
        var time = new FakeTimeProvider();
        var options = WindowOptions(TimeSpan.FromSeconds(5));
        options.PermitsPerInterval = 0;
        options.MaxPauseWaiters = 1;
        var (handler, registry, transport) = MakeHandler(options, time);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };

        for (var round = 1; round <= 2; round++)
        {
            var start = time.GetUtcNow();
            registry.GetOrCreate(Cluster).PauseUntil(start + TimeSpan.FromSeconds(1));
            var request = client.GetAsync("https://vendor.example/api");
            await AdvanceUntilAsync(time, request, start + TimeSpan.FromSeconds(5));
            Assert.Equal(HttpStatusCode.OK, (await request).StatusCode);
            Assert.Equal(round, transport.Arrivals);
        }
    }

    [Fact]
    public async Task FullPauseWaiterBound_RefusesAndLogsTheBoundAndRetryAfter()
    {
        var time = new FakeTimeProvider();
        var options = WindowOptions(TimeSpan.FromSeconds(10));
        options.PermitsPerInterval = 0;
        options.MaxPauseWaiters = 1;
        var logs = new List<string?>();
        var logger = new LoggerFactory([new CapturingLoggerProvider(logs)]).CreateLogger<ThrottleHandler>();
        var (handler, registry, transport) = MakeHandler(options, time, logger);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };

        var start = time.GetUtcNow();
        registry.GetOrCreate(Cluster).PauseUntil(start + TimeSpan.FromSeconds(5));
        var holder = client.GetAsync("https://vendor.example/api"); // takes the only slot
        Assert.False(holder.IsCompleted);

        var refused = await client.GetAsync("https://vendor.example/api");
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Equal(TimeSpan.FromSeconds(5), refused.Headers.RetryAfter?.Delta);
        Assert.Contains(
            "Cluster 'cluster-a': a request waiting out the vendor pause was refused, the pause-waiter bound of 1 was full; retry after 00:00:05.",
            logs);

        await AdvanceUntilAsync(time, holder, start + TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, (await holder).StatusCode);
        Assert.Equal(1, transport.Arrivals);
    }

    private static ThrottleOptions WindowOptions(TimeSpan maxQueueWait) =>
        new()
        {
            PermitsPerInterval = 1,
            Interval = TimeSpan.FromSeconds(10),
            QueueLimit = 20,
            MaxQueueWait = maxQueueWait,
        };

    private static (ThrottleHandler Handler, ClusterThrottleRegistry Registry, CountingTransport Transport) MakeHandler(
        ThrottleOptions options, TimeProvider time, ILogger<ThrottleHandler>? logger = null)
    {
        var transport = new CountingTransport();
        var registry = new ClusterThrottleRegistry(options, time);
        var handler = new ThrottleHandler(
            new TailHandler(transport), registry.GetOrCreate(Cluster), Cluster, time, logger);
        return (handler, registry, transport);
    }

    private static async Task AdvanceUntilAsync(FakeTimeProvider time, Task request, DateTimeOffset horizon)
    {
        while (!request.IsCompleted)
        {
            Assert.True(time.GetUtcNow() < horizon, "gave up advancing fake time while the request was still held.");
            time.Advance(TimeSpan.FromMilliseconds(1));
            await Task.Yield();
        }
    }

    /// <summary>
    /// Advances the fake clock to <paramref name="stop"/> and no further, then gives the
    /// handler wall-clock time to answer: a request that went on to queue would need more
    /// fake time and so would not answer at all.
    /// </summary>
    private static async Task<HttpResponseMessage> AdvanceToThenAwaitAsync(
        FakeTimeProvider time, Task<HttpResponseMessage> request, DateTimeOffset stop)
    {
        while (!request.IsCompleted && time.GetUtcNow() < stop)
        {
            time.Advance(TimeSpan.FromMilliseconds(1));
            await Task.Yield();
        }

        var answered = await Task.WhenAny(request, Task.Delay(TimeSpan.FromSeconds(5))) == request;
        Assert.True(answered, $"the request was still held with the fake clock stopped at the deadline (+{stop}).");
        return await request;
    }

    private static async Task<string> ReadProblemCodeAsync(HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return document.RootElement.GetProperty("extensions").GetProperty("code").GetString()!;
    }

    /// <summary>Immediate 200s with a thread-safe arrival count (the chain's end).</summary>
    private sealed class CountingTransport : HttpMessageHandler
    {
        private int _arrivals;

        public int Arrivals => Volatile.Read(ref _arrivals);

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _arrivals);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("ok") });
        }
    }

    /// <summary>DelegatingHandler tail over a raw transport (the chain's end).</summary>
    private sealed class TailHandler(HttpMessageHandler inner) : DelegatingHandler
    {
        private readonly HttpMessageInvoker _invoker = new(inner);

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            _invoker.SendAsync(request, cancellationToken);
    }
}

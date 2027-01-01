using System.Net;
using System.Text.Json;
using CredProx;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The vendor pause is scoped to the (credential, partition) whose request drew the vendor
/// 429: other partitions and other credentials keep flowing, while unpartitioned traffic is
/// scoped by the credential alone (the "c:" scope), and credential-free traffic keeps the
/// cluster-wide pause.
/// </summary>
public sealed class ThrottlePartitionPauseTests
{
    private const string Cluster = "cluster-a";

    private static (HttpClient Client, StubHttpHandler Upstream, ClusterThrottleState State) Build(
        FakeTimeProvider time, Func<HttpRequestMessage, bool> throttled)
    {
        var upstream = new StubHttpHandler((request, _) =>
        {
            if (!throttled(request))
            {
                return new HttpResponseMessage(HttpStatusCode.OK);
            }

            var response = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            response.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.FromSeconds(30));
            return response;
        });
        var options = new ThrottleOptions { PermitsPerInterval = 0, MaxQueueWait = TimeSpan.FromSeconds(1) };
        var registry = new ClusterThrottleRegistry(options, time);
        var state = registry.GetOrCreate(Cluster);
        var handler = new ThrottleHandler(new Tail(upstream), state, Cluster, time);
        return (new HttpClient(handler), upstream, state);
    }

    // A request as the core hands it to the outbound pipeline: the request state on the
    // message, the route's credential in its metadata, the admitted partition on the state.
    private static HttpRequestMessage Request(string? credential, string? partition)
    {
        var metadata = credential is null
            ? null
            : new Dictionary<string, string> { [CredProxMetadata.Credential] = credential };
        var context = M4Contexts.Create(out var proxyRequest, metadata);
        var state = context.Features.Get<CredProxRequestState>()!;
        state.Partition = partition;
        proxyRequest.Options.Set(CredProxRequestOptions.RequestState, state);
        proxyRequest.Options.Set(new HttpRequestOptionsKey<string>("test.tag"), $"{credential}/{partition}");
        return proxyRequest;
    }

    private static bool Tagged(HttpRequestMessage request, string tag) =>
        request.Options.TryGetValue(new HttpRequestOptionsKey<string>("test.tag"), out var value) && value == tag;

    private static async Task<string?> ProblemCodeAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync();
        if (string.IsNullOrEmpty(body))
        {
            return null;
        }

        using var document = JsonDocument.Parse(body);
        return document.RootElement.GetProperty("code").GetString();
    }

    [Fact]
    public async Task VendorThrottle_OnOnePartition_LeavesOtherPartitionsAndCredentialsFlowing()
    {
        var time = new FakeTimeProvider();
        var (client, upstream, state) = Build(time, request => Tagged(request, "vendor/a"));
        using var owned = client;

        var vendor = await client.SendAsync(Request("vendor", "a"));
        Assert.Equal(HttpStatusCode.TooManyRequests, vendor.StatusCode);
        Assert.Null(await ProblemCodeAsync(vendor)); // the vendor's own 429

        // The throttled partition is paused past the wait bound and refused locally.
        var paused = await client.SendAsync(Request("vendor", "a"));
        Assert.Equal("credprox.throttled", await ProblemCodeAsync(paused));

        // Another partition, the same partition under another credential, and unpartitioned
        // traffic all reach the vendor.
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Request("vendor", "b"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Request("other", "a"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Request("vendor", null))).StatusCode);
        Assert.Equal(4, upstream.Requests.Count);
        Assert.Equal(TimeSpan.Zero, state.PauseRemaining(time));

        time.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(Request("vendor", "a"))).StatusCode);
        Assert.Equal(5, upstream.Requests.Count); // the pause ended; the vendor is asked again
    }

    [Fact]
    public async Task VendorThrottle_Unpartitioned_PausesOnlyThatCredentialsUnpartitionedTraffic()
    {
        var time = new FakeTimeProvider();
        var (client, upstream, _) = Build(time, request => Tagged(request, "vendor/"));
        using var owned = client;

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(Request("vendor", null))).StatusCode);

        // The pause is scoped by credential: the same credential's unpartitioned traffic
        // is refused locally, another credential keeps flowing.
        var paused = await client.SendAsync(Request("vendor", null));
        Assert.Equal("credprox.throttled", await ProblemCodeAsync(paused));
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(Request("other", null))).StatusCode);
        Assert.Equal(2, upstream.Requests.Count);
    }

    private sealed class Tail(HttpMessageHandler inner) : DelegatingHandler
    {
        private readonly HttpMessageInvoker _invoker = new(inner);

        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            _invoker.SendAsync(request, cancellationToken);
    }
}

using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.Extensions.Time.Testing;
using Xunit;
using Yarp.ReverseProxy.Forwarder;
namespace CredProx.Tests;

/// <summary>
/// Attack cases for the reload-consistency fixes: the edges the builder's
/// one-cell-per-finding suite does not drive — sequential holds, the destination
/// half of the per-request snapshot, partitioned pause scopes, the scrubbing-on
/// and unsupported-encoding skips, deflate, chunk-boundary reads, CR line
/// endings, and the connection round trip.
/// </summary>
public sealed class StreamCAttackTests
{
    // ---------------------------------------------------------------- #7
    private sealed record BindResult(int Call);
    private sealed class FiringSecretSource : ISecretSource
    {
        private CancellationTokenSource _cts = new();
        public string Scheme => "test";
        public ValueTask<string?> GetSecretAsync(string name, CancellationToken cancellationToken) =>
            new((string?)null);
        public IChangeToken GetChangeToken() => new CancellationChangeToken(Volatile.Read(ref _cts).Token);
        public void Fire() => Interlocked.Exchange(ref _cts, new CancellationTokenSource()).Cancel();
    }
    private static (ReloadingRegistry<BindResult> Registry, FiringSecretSource Source)
        BuildRegistry(Func<BindResult, BindResult> rebind, ReloadHoldGate gate)
    {
        var source = new FiringSecretSource();
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Probe"] = "x" })
            .Build();
        var registry = new ReloadingRegistry<BindResult>(
            new BindResult(0), rebind, source, configuration, _ => { }, _ => { }, gate);
        return (registry, source);
    }

    [Fact]
    public void TwoSequentialHolds_EachHoldsEveryRegistryUntilItRebinds()
    {
        var gate = new ReloadHoldGate();
        var calls = 0;
        var (healthy, healthySource) = BuildRegistry(_ => new BindResult(Interlocked.Increment(ref calls)), gate);
        var failures = 0;
        var (failing, failingSource) = BuildRegistry(
            _ => Interlocked.Increment(ref failures) is 1 or 2
                ? throw new InvalidOperationException("bind refused")
                : new BindResult(Interlocked.Increment(ref calls)),
            gate);

        Assert.True(healthy.BindsCurrentConfiguration());

        failingSource.Fire(); // failure 1 holds both
        Assert.False(healthy.BindsCurrentConfiguration());
        Assert.False(failing.BindsCurrentConfiguration());

        healthySource.Fire(); // healthy rebinds and stamps the new version
        Assert.True(healthy.BindsCurrentConfiguration());
        Assert.False(failing.BindsCurrentConfiguration());

        failingSource.Fire(); // failure 2 holds everything again, healthy included
        Assert.False(healthy.BindsCurrentConfiguration());
        Assert.False(failing.BindsCurrentConfiguration());

        healthySource.Fire();
        Assert.True(healthy.BindsCurrentConfiguration());
        failingSource.Fire(); // failure 4 succeeds
        Assert.True(failing.BindsCurrentConfiguration());
        Assert.True(healthy.BindsCurrentConfiguration());
    }

    // ---------------------------------------------------------------- #18
    [Fact]
    public async Task DestinationSnapshot_IsTakenOncePerRequest_AcrossAReload()
    {
        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Destinations:contoso:Template"] = "https://vendor.example/api",
        });
        var configuration = new ConfigurationBuilder().Add(source).Build();
        var reloadable = (ReloadableMemoryConfigurationProvider)configuration.Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();
        var provider = new DestinationRegistryProvider(
            new DestinationBinder(configuration, []),
            new ConfigurationSecretSource(configuration),
            NullLogger<DestinationRegistryProvider>.Instance,
            configuration,
            null);
        var feature = new DestinationResolutionFeature(provider);
        var context = M4Contexts.Create(out _, new() { [CredProxMetadata.Destination] = "contoso" });

        await feature.ApplyAsync(context, default);
        var state = context.Features.Get<CredProxRequestState>()!;
        var snapshot = state.DestinationSnapshot;
        Assert.NotNull(snapshot);
        var firstPrefix = state.DestinationPrefix;
        Assert.Equal("https://vendor.example/api", firstPrefix);

        reloadable.Set("CredProx:Destinations:contoso:Template", "https://other.example/api");
        reloadable.Reload();
        Assert.NotSame(snapshot, provider.Current);

        await feature.ApplyAsync(context, default); // same request state, second pass
        Assert.Same(snapshot, state.DestinationSnapshot);
        Assert.Equal(firstPrefix, state.DestinationPrefix); // the old generation still serves
    }

    // ---------------------------------------------------------------- #4
    private static (HttpClient Client, StubHttpHandler Upstream) BuildThrottle(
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
        var state = registry.GetOrCreate("cluster-a");
        var handler = new ThrottleHandler(new Tail(upstream), state, "cluster-a", time);
        return (new HttpClient(handler), upstream);
    }
    private static HttpRequestMessage ThrottleRequest(string? credential, string? partition)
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
        using var document = System.Text.Json.JsonDocument.Parse(body);
        return document.RootElement.GetProperty("code").GetString();
    }
    private sealed class Tail(HttpMessageHandler inner) : DelegatingHandler
    {
        private readonly HttpMessageInvoker _invoker = new(inner);
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            _invoker.SendAsync(request, cancellationToken);
    }

    [Fact]
    public async Task VendorThrottle_PartitionedScopesStayPerPairAndKeylessPausesGlobally()
    {
        var time = new FakeTimeProvider();
        var (client, upstream) = BuildThrottle(time, request => Tagged(request, "vendor-a/p1") || Tagged(request, "/"));
        using var owned = client;

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(ThrottleRequest("vendor-a", "p1"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(ThrottleRequest("vendor-a", "p2"))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(ThrottleRequest("vendor-b", "p1"))).StatusCode);
        // Keyless traffic 429s and pauses the cluster-wide (null) scope.
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(ThrottleRequest(null, null))).StatusCode);
        Assert.Equal("credprox.throttled", await ProblemCodeAsync(await client.SendAsync(ThrottleRequest(null, null))));
        // The vendor-a/p1 pause is a separate scope: still held, refused locally.
        Assert.Equal("credprox.throttled", await ProblemCodeAsync(await client.SendAsync(ThrottleRequest("vendor-a", "p1"))));
        Assert.Equal(4, upstream.Requests.Count);

        time.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(ThrottleRequest("vendor-a", "p1"))).StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(ThrottleRequest(null, null))).StatusCode);
        Assert.Equal(6, upstream.Requests.Count);
    }

    // ---------------------------------------------------------------- #9
    private static byte[] Gzip(string text)
    {
        using var buffer = new MemoryStream();
        using (var gzip = new System.IO.Compression.GZipStream(
                   buffer, System.IO.Compression.CompressionLevel.Optimal, true))
        {
            gzip.Write(Encoding.UTF8.GetBytes(text));
        }
        return buffer.ToArray();
    }
    private static byte[] Deflate(string text)
    {
        using var buffer = new MemoryStream();
        using (var deflate = new System.IO.Compression.DeflateStream(buffer, System.IO.Compression.CompressionLevel.Optimal, true))
        {
            deflate.Write(Encoding.UTF8.GetBytes(text));
        }
        return buffer.ToArray();
    }
    private sealed class CollectingMeteringLogger(List<string> messages) : ILogger<CredProxMeteringResponseFeature>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            messages.Add(formatter(state, exception));
    }
    private static (CredProxMeteringResponseFeature Feature, MeteringRequestState Metering, List<string> Messages, CredProxRequestState State)
        BuildMetering(bool scrubbing, byte[] compressed, string encoding)
    {
        var services = new ServiceCollection()
            .AddSingleton(new CredProxMeteringReloadGuard(
                new ConfigurationBuilder().Build(),
                NullLogger<CredProxMeteringReloadGuard>.Instance))
            .AddSingleton(new CredProxMeteringOptions())
            .AddSingleton(new CredProxScrubbingOptions { Enabled = scrubbing })
            .AddTransient<IUsageReader, AnthropicJsonUsageReader>()
            .BuildServiceProvider();
        var messages = new List<string>();
        var feature = new CredProxMeteringResponseFeature(services, new CredProxMeteringOptions(), new CollectingMeteringLogger(messages));
        var context = M4Contexts.Create(
            out _, new Dictionary<string, string> { ["CredProx.Metering.Usage"] = "anthropic" });
        var metering = new MeteringRequestState();
        context.Features.Set(metering);
        var state = context.Features.Get<CredProxRequestState>()!;
        var content = new ByteArrayContent(compressed);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        content.Headers.ContentEncoding.Add(encoding);
        state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        return (feature, metering, messages, state);
    }

    [Fact]
    public async Task EncodedBody_ScrubbingOn_KeepsTheSkipAndWarns()
    {
        var (feature, metering, messages, state) =
            BuildMetering(scrubbing: true, Gzip("""{"usage":{"input_tokens":3,"output_tokens":5}}"""), "gzip");
        await feature.ApplyAsync(state.HttpContext, default);
        Assert.Null(metering.UsagePeek);
        Assert.Null(metering.Usage);
        Assert.Contains(messages, m => m.Contains("Content-Encoding"));
    }

    [Fact]
    public async Task EncodedBody_BrEncoding_KeepsTheSkipAndWarns()
    {
        var (feature, metering, messages, state) =
            BuildMetering(scrubbing: false, Gzip("""{"usage":{"input_tokens":3,"output_tokens":5}}"""), "br");
        await feature.ApplyAsync(state.HttpContext, default);
        Assert.Null(metering.UsagePeek);
        Assert.Null(metering.Usage);
        Assert.Contains(messages, m => m.Contains("Content-Encoding"));
    }

    [Fact]
    public async Task EncodedBody_Deflate_IsDecodedOnTheSideCopy()
    {
        var compressed = Deflate("""{"usage":{"input_tokens":4,"output_tokens":6}}""");
        var (feature, metering, messages, state) = BuildMetering(false, compressed, "deflate");
        await feature.ApplyAsync(state.HttpContext, default);
        Assert.NotNull(metering.UsagePeek);
        Assert.DoesNotContain(messages, m => m.Contains("Content-Encoding"));
        await using var stream = await state.ProxyResponse!.Content!.ReadAsStreamAsync();
        using var drained = new MemoryStream();
        await stream.CopyToAsync(drained);
        Assert.Equal(compressed, drained.ToArray());
        Assert.Equal(4, metering.Usage!.InputTokens);
        Assert.Equal(6, metering.Usage.OutputTokens);
    }

    [Fact]
    public async Task EncodedBody_SmallChunks_ForwardEveryWireByte()
    {
        var text = "{\"usage\":{\"input_tokens\":9,\"output_tokens\":11},\"pad\":\"" + new string('x', 1500) + "\"}";
        var compressed = Gzip(text);
        var (feature, metering, _, state) = BuildMetering(false, compressed, "gzip");
        await feature.ApplyAsync(state.HttpContext, default);
        Assert.NotNull(metering.UsagePeek);
        await using var stream = await state.ProxyResponse!.Content!.ReadAsStreamAsync();
        using var drained = new MemoryStream();
        var buffer = new byte[7]; // small chunks: every read crosses the re-decompress boundary
        int read;
        while ((read = await stream.ReadAsync(buffer)) > 0)
        {
            drained.Write(buffer, 0, read);
        }
        Assert.Equal(compressed, drained.ToArray());
    }

    /// <summary>
    /// The gap the wire-identity cell leaves open: read in 7-byte chunks, the peek's
    /// suffix feed must skip the already-fed prefix on every re-decompress pass, so the
    /// reader sees each decompressed byte exactly once and the usage survives whatever
    /// chunk boundaries the wire delivers — the same decompressed bytes fed as uniform
    /// 7-byte chunks report it, and the loss was the suffix-feed pattern, not the
    /// walker. The wire bytes are always correct either way.
    /// </summary>
    [Fact]
    public async Task DecodedPeek_SuffixFeedKeepsUsageAcrossChunkBoundaries()
    {
        var text = "{\"usage\":{\"input_tokens\":9,\"output_tokens\":11},\"pad\":\"" + new string('x', 1500) + "\"}";
        var compressed = Gzip(text);
        var (feature, metering, _, state) = BuildMetering(false, compressed, "gzip");
        await feature.ApplyAsync(state.HttpContext, default);
        await using var stream = await state.ProxyResponse!.Content!.ReadAsStreamAsync();
        var buffer = new byte[7];
        while (await stream.ReadAsync(buffer) > 0)
        {
        }
        var peeked = Assert.IsType<AnthropicJsonUsageReader>(metering.Usage);
        Assert.Equal(9, peeked.InputTokens);
        Assert.Equal(11, peeked.OutputTokens);

        var plain = Encoding.UTF8.GetBytes(text);
        var single = new AnthropicJsonUsageReader();
        single.Observe(plain, endOfStream: true);
        Assert.Equal(9, single.InputTokens); // single-chunk control
        var direct = new AnthropicJsonUsageReader();
        for (var i = 0; i < plain.Length; i += 7)
        {
        direct.Observe(plain.AsSpan(i, Math.Min(7, plain.Length - i)), endOfStream: false);
        }
        direct.Observe(ReadOnlySpan<byte>.Empty, endOfStream: true);
        Assert.Equal(9, direct.InputTokens); // the walker itself keeps it
    }

    // ---------------------------------------------------------------- #14
    [Fact]
    public void SseEvent_CrCrLfLoneCrAndTrailingCr_ParseTheSameUsage()
    {
        const string start = """data: {"type":"message_start","message":{"usage":{"input_tokens":7,"output_tokens":1}}}""";
        const string delta = """data: {"type":"message_delta","usage":{"output_tokens":2}}""";
        var lf = new StringBuilder();
        for (var i = 0; i < 50; i++)
        {
            lf.Append("#keepalive\n");
        }
        lf.Append(start).Append("\n\n").Append(delta).Append('\n');
        var cr = new StringBuilder();
        for (var i = 0; i < 50; i++)
        {
            cr.Append("#keepalive\r\n");
        }
        cr.Append(start).Append("\r\r").Append(delta).Append('\r'); // lone CR pair, trailing lone CR
        var reference = new AnthropicSseUsageReader();
        reference.Observe(Encoding.UTF8.GetBytes(lf.ToString()), endOfStream: true);
        var attacked = new AnthropicSseUsageReader();
        attacked.Observe(Encoding.UTF8.GetBytes(cr.ToString()), endOfStream: true);
        Assert.Equal(reference.InputTokens, attacked.InputTokens);
        Assert.Equal(reference.OutputTokens, attacked.OutputTokens);
        Assert.Equal(7, attacked.InputTokens);
        Assert.Equal(2, attacked.OutputTokens);
    }

    // ---------------------------------------------------------------- #19
    private sealed class TestFactory : CredProxForwarderHttpClientFactory, IDisposable
    {
        private readonly ServiceProvider _services;
        public TestFactory(ServiceProvider services) : base(services) => _services = services;
        public void Configure(ForwarderHttpClientContext context, SocketsHttpHandler handler) =>
            ConfigureHandler(context, handler);
        public void Dispose() => _services.Dispose();
    }
    private static (TestFactory Factory, X509Certificate2 First) BuildFactory()
    {
        var first = TestCertificates.CreateSelfSigned("lease-cert-a");
        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Connections:contoso:ClientCertificate"] = "secret:contoso-cert",
            ["CredProx:Secrets:contoso-cert"] = TestCertificates.PfxBase64(first),
        });
        var config = new ConfigurationBuilder().Add(source).Build();
        var registry = new ConnectionBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            NullLoggerFactory.Instance).Bind();
        var collection = new ServiceCollection();
        collection.AddSingleton(registry);
        collection.AddSingleton<IOptions<RefreshOn401Options>>(Options.Create(new RefreshOn401Options()));
        return (new TestFactory(collection.BuildServiceProvider()), first);
    }
    private static ForwarderHttpClientContext ConnectionContext() =>
        new()
        {
            ClusterId = "cluster-1",
            NewConfig = new Yarp.ReverseProxy.Configuration.HttpClientConfig(),
            OldConfig = new Yarp.ReverseProxy.Configuration.HttpClientConfig(),
            NewMetadata = new Dictionary<string, string> { [CredProxMetadata.Connection] = "contoso" },
        };
    private static ForwarderHttpClientContext NoConnectionContext() =>
        new()
        {
            ClusterId = "cluster-1",
            NewConfig = new Yarp.ReverseProxy.Configuration.HttpClientConfig(),
            OldConfig = new Yarp.ReverseProxy.Configuration.HttpClientConfig(),
            NewMetadata = new Dictionary<string, string>(),
        };

    [Fact]
    public void ClusterSwitchesConnectionNoneConnection_RebuildsWithAFreshLease()
    {
        var (factory, first) = BuildFactory();
        using (factory)
        {
            var handler = new SocketsHttpHandler();
            factory.Configure(ConnectionContext(), handler);
            var certificate = Assert.IsType<X509Certificate2>(Assert.Single(handler.SslOptions.ClientCertificates!));
            Assert.NotEqual(IntPtr.Zero, certificate.Handle);
            factory.Configure(NoConnectionContext(), new SocketsHttpHandler());
            Assert.Equal(IntPtr.Zero, certificate.Handle); // the first lease is released
            var second = new SocketsHttpHandler();
            factory.Configure(ConnectionContext(), second);
            var rebuilt = Assert.IsType<X509Certificate2>(Assert.Single(second.SslOptions.ClientCertificates!));
            Assert.NotEqual(IntPtr.Zero, rebuilt.Handle);
            Assert.NotSame(certificate, rebuilt); // a fresh lease, not the released one
        }
    }
}

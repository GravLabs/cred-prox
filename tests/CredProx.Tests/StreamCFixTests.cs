using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.Extensions.Time.Testing;
using Xunit;
using Yarp.ReverseProxy.Forwarder;
namespace CredProx.Tests;
/// <summary>
/// The 0.23.0 deep audit's stream C: reload consistency and operations. One cell per
/// finding, each written so reverting the fix turns it red — the hold gate's cross-registry
/// hold, the per-request generation snapshot, the credential-scoped vendor pause, the
/// decompressed peek on usage-metered encoded bodies, the linear SSE event scan, and the
/// stale certificate lease release when a cluster drops its connection.
/// </summary>
public sealed class StreamCFixTests
{
    // ---------------------------------------------------------------- #7: the hold gate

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

    private static (ReloadingRegistry<BindResult> Registry, FiringSecretSource Source, ReloadHoldGate Gate)
        BuildRegistry(Func<BindResult, BindResult> rebind, ReloadHoldGate? gate)
    {
        var source = new FiringSecretSource();
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Probe"] = "x" })
            .Build();
        var registry = new ReloadingRegistry<BindResult>(
            new BindResult(0), rebind, source, configuration, _ => { }, _ => { }, gate);
        return (registry, source, gate!);
    }

    [Fact]
    public void FailedRebind_HoldsEveryRegistryUntilEachRebindsAgain()
    {
        var gate = new ReloadHoldGate();
        var calls = 0;
        var (healthy, healthySource, _) = BuildRegistry(_ => new BindResult(Interlocked.Increment(ref calls)), gate);
        var failures = 0;
        var (failing, failingSource, _) = BuildRegistry(
            _ => Interlocked.Increment(ref failures) == 1
                ? throw new InvalidOperationException("bind refused")
                : new BindResult(Interlocked.Increment(ref calls)),
            gate);

        // The healthy registry committed before the failure; the failure holds it.
        Assert.True(healthy.BindsCurrentConfiguration());
        failingSource.Fire();
        Assert.False(healthy.BindsCurrentConfiguration()); // held: its commit predates the hold
        Assert.False(failing.BindsCurrentConfiguration()); // its own rebind failed

        // Each registry recovers by rebinds the current configuration again.
        healthySource.Fire();
        Assert.True(healthy.BindsCurrentConfiguration());
        Assert.False(failing.BindsCurrentConfiguration()); // still held until IT rebinds
        failingSource.Fire();
        Assert.True(failing.BindsCurrentConfiguration());
    }

    [Fact]
    public void FailedRebind_WithoutAGate_LeavesTheOtherRegistryUnheld()
    {
        var calls = 0;
        var (healthy, _, _) = BuildRegistry(_ => new BindResult(Interlocked.Increment(ref calls)), null);
        var (failing, failingSource, _) = BuildRegistry(_ => throw new InvalidOperationException("bind refused"), null);

        Assert.True(healthy.BindsCurrentConfiguration());
        failingSource.Fire();
        // No gate: the failure holds nothing, and the healthy registry keeps serving
        // the current configuration.
        Assert.True(healthy.BindsCurrentConfiguration());
    }

    // ------------------------------------------------- #18: one generation per request

    public sealed class SnapshotOptions : IHasAttachment
    {
        public string Value { get; set; } = "recorded";
        CredentialLocation IHasAttachment.Location => CredentialLocation.Header;
        string IHasAttachment.Name => "X-Recorded";
        string? IHasAttachment.Prefix => null;
    }

    public sealed class SnapshotProvider : ICredentialProvider<SnapshotOptions>
    {
        public string Type => "Recording";
        public ValueTask<string> GetCredentialAsync(
            SnapshotOptions options,
            ISecretAccessor secrets,
            CredentialRequestContext context,
            CancellationToken cancellationToken) =>
            new(options.Value);
    }

    private sealed class SnapshotCache : ITokenCache
    {
        public ValueTask<string> GetTokenAsync(
            string credential,
            string? partition,
            Func<CancellationToken, ValueTask<(string Value, DateTimeOffset ExpiresAt)>> acquire,
            CancellationToken cancellationToken) =>
            throw new NotSupportedException("the attach feature does not acquire through the cache directly");
        public void Invalidate(string credential, string? partition)
        {
        }
    }

    [Fact]
    public async Task CredentialSnapshot_IsTakenOncePerRequest_AcrossAReload()
    {
        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Credentials:contoso:Type"] = "Recording",
            ["CredProx:Credentials:contoso:Value"] = "first-value",
        });
        var configuration = new ConfigurationBuilder().Add(source).Build();
        var reloadable = (ReloadableMemoryConfigurationProvider)configuration.Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();
        var cache = new SnapshotCache();
        var services = new ServiceCollection();
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(configuration);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxCredentialType<SnapshotProvider, SnapshotOptions>("Recording");
        services.AddCredProxCredentials(configuration);
        services.AddSingleton<ITokenCache>(cache);
        var provider = services.BuildServiceProvider();
        var feature = new CredentialAttachFeature(
            provider.GetRequiredService<CredentialRegistryProvider>(),
            cache,
            NullLogger<CredentialAttachFeature>.Instance);

        var route = new Dictionary<string, string> { [CredProxMetadata.Credential] = "contoso" };
        var context = M4Contexts.Create(out var proxyRequest, route);
        await feature.ApplyAsync(context, default);
        var state = context.Features.Get<CredProxRequestState>()!;
        var snapshot = state.CredentialSnapshot;
        Assert.NotNull(snapshot);
        Assert.Equal("first-value", Assert.Single(proxyRequest.Headers.GetValues("X-Recorded")));

        // A reload lands while the request still lives: the registry now binds the new
        // value, but the request keeps the generation it snapshotted.
        reloadable.Set("CredProx:Credentials:contoso:Value", "second-value");
        reloadable.Reload();
        Assert.NotSame(snapshot, provider.GetRequiredService<CredentialRegistryProvider>().Current);

        await feature.ApplyAsync(context, default); // same request state, second pass
        Assert.Same(snapshot, state.CredentialSnapshot);
        Assert.Equal("first-value", Assert.Single(proxyRequest.Headers.GetValues("X-Recorded")));
    }

    // ------------------------------------------------- #4: the credential-scoped pause

    private static (HttpClient Client, StubHttpHandler Upstream, ClusterThrottleState State) BuildThrottle(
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
        return (new HttpClient(handler), upstream, state);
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
    public async Task VendorThrottle_Unpartitioned_ScopesThePauseByCredential()
    {
        var time = new FakeTimeProvider();
        var (client, upstream, _) = BuildThrottle(time, request => Tagged(request, "vendor-a/"));
        using var owned = client;

        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(ThrottleRequest("vendor-a", null))).StatusCode);

        // The paused credential is refused locally; another credential and credential-free
        // traffic keep flowing — the pause is scoped by credential, not cluster-wide.
        Assert.Equal("credprox.throttled", await ProblemCodeAsync(await client.SendAsync(ThrottleRequest("vendor-a", null))));
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(ThrottleRequest("vendor-b", null))).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.SendAsync(ThrottleRequest(null, null))).StatusCode);
        Assert.Equal(3, upstream.Requests.Count);

        time.Advance(TimeSpan.FromSeconds(30));
        // The pause ended; the vendor is asked again and still throttles this credential.
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.SendAsync(ThrottleRequest("vendor-a", null))).StatusCode);
        Assert.Equal(4, upstream.Requests.Count);
    }

    // --------------------------------------- #9: the decompressed peek on encoded bodies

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

    [Fact]
    public async Task EncodedBody_ScrubbingOff_DecompressedSideCopyIsMeteredAndWireBytesUnchanged()
    {
        var compressed = Gzip("""{"usage":{"input_tokens":3,"output_tokens":5}}""");
        var services = new ServiceCollection()
            .AddSingleton(new CredProxMeteringReloadGuard(
                new ConfigurationBuilder().Build(),
                NullLogger<CredProxMeteringReloadGuard>.Instance))
            .AddSingleton(new CredProxMeteringOptions())
            .AddSingleton(new CredProxScrubbingOptions { Enabled = false })
            .AddTransient<IUsageReader, AnthropicJsonUsageReader>()
            .BuildServiceProvider();
        var messages = new List<string>();
        var logger = new CollectingMeteringLogger(messages);
        var feature = new CredProxMeteringResponseFeature(services, new CredProxMeteringOptions(), logger);

        var context = M4Contexts.Create(
            out _, new Dictionary<string, string> { ["CredProx.Metering.Usage"] = "anthropic" });
        var metering = new MeteringRequestState();
        context.Features.Set(metering);
        var state = context.Features.Get<CredProxRequestState>()!;
        var content = new ByteArrayContent(compressed);
        content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
        content.Headers.ContentEncoding.Add("gzip");
        state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };

        await feature.ApplyAsync(context, default);

        Assert.NotNull(metering.UsagePeek); // the peek installed instead of being skipped
        Assert.NotNull(metering.Usage);
        Assert.DoesNotContain(messages, m => m.Contains("Content-Encoding")); // no skip warning

        // The wire bytes stay exactly what the vendor sent; the reader sees the
        // decompressed text of the same chunks.
        await using var stream = await state.ProxyResponse.Content!.ReadAsStreamAsync();
        using var drained = new MemoryStream();
        await stream.CopyToAsync(drained);
        Assert.Equal(compressed, drained.ToArray());
        Assert.Equal(3, metering.Usage!.InputTokens);
        Assert.Equal(5, metering.Usage.OutputTokens);
    }

    private sealed class CollectingMeteringLogger(List<string> messages) : ILogger<CredProxMeteringResponseFeature>
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            messages.Add(formatter(state, exception));
    }

    // ------------------------------------------------- #14: the linear SSE event scan

    [Fact]
    public void ManyLinesInOneEvent_OneForwardScanParsesTheEvent()
    {
        var text = new StringBuilder();
        for (var i = 0; i < 300; i++)
        {
            text.Append("#keepalive\n");
        }
        text.Append("""data: {"type":"message_start","message":{"usage":{"input_tokens":7,"output_tokens":1}}}""")
            .Append("\n\n")
            .Append("""data: {"type":"message_delta","usage":{"output_tokens":2}}""")
            .Append('\n');
        var reader = new AnthropicSseUsageReader();
        reader.Observe(Encoding.UTF8.GetBytes(text.ToString()), endOfStream: true);
        Assert.Equal(7, reader.InputTokens);
        Assert.Equal(2, reader.OutputTokens);
    }

    // --------------------------------------------- #19: the stale certificate lease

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
    public void ClusterSwitchesFromConnectionToNone_ReleasesTheStaleLease()
    {
        var (factory, first) = BuildFactory();
        using (factory)
        {
            var handler = new SocketsHttpHandler();
            factory.Configure(ConnectionContext(), handler);
            var certificate = Assert.IsType<X509Certificate2>(Assert.Single(handler.SslOptions.ClientCertificates!));
            Assert.NotEqual(IntPtr.Zero, certificate.Handle);

            // The cluster now references no connection: the lease the previous
            // generation retained must be released and dropped, or the stale
            // certificate stays retained forever.
            factory.Configure(NoConnectionContext(), new SocketsHttpHandler());
            Assert.Equal(IntPtr.Zero, certificate.Handle);
        }
    }

    // ------------------------------------- #7 effect: the atomic publish at the wire

    // A reload that redefines the credential AND breaks the destination serves NONE of
    // its new definitions: the next request attaches the OLD credential, observed at
    // the upstream, and a clean reload afterwards publishes the new one.
    [Fact]
    public async Task PartiallyFailedReload_ServesTheOldCredentialGeneration_AtTheUpstream()
    {
        var seen = new List<(string? Contoso, string? Contoso2)>();
        using var upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(context =>
                {
                    seen.Add((
                        context.Request.Headers["X-Contoso"].ToString(),
                        context.Request.Headers["X-Contoso2"].ToString()));
                    return context.Response.WriteAsync("upstream-ok");
                }));
            })
            .Start();
        var transport = upstream.GetTestServer().CreateHandler();

        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Destinations:acme:Template"] = "http://upstream.example/acme",
            ["CredProx:Credentials:contoso:Type"] = "StaticKey",
            ["CredProx:Credentials:contoso:Secret"] = "secret:contoso-key",
            ["CredProx:Credentials:contoso:Name"] = "X-Contoso",
            ["CredProx:Secrets:contoso-key"] = "contoso-key-value",
            ["ReverseProxy:Routes:acme:ClusterId"] = "acme",
            ["ReverseProxy:Routes:acme:Match:Path"] = "/acme/{**catch-all}",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Destination"] = "acme",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Credential"] = "contoso",
            ["ReverseProxy:Clusters:acme:Destinations:static:Address"] = "http://static.example/",
        });
        var logs = new List<string?>();
        var host = new HostBuilder()
            .ConfigureAppConfiguration(build => build.Add(source))
            .ConfigureLogging(l => l.AddProvider(new CapturingLoggerProvider(logs)))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new InProcessTransportFactory(sp, transport));
            })
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapReverseProxy());
                });
            })
            .Start();
        using (host)
        {
            var reloadable = ((IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>()).Providers
                .OfType<ReloadableMemoryConfigurationProvider>().Single();
            var client = host.GetTestServer().CreateClient();

            var first = await client.GetAsync("/acme/x");
            Assert.Equal(HttpStatusCode.OK, first.StatusCode);
            Assert.Equal(("contoso-key-value", ""), seen[^1]);

            // The credential rebinds under a NEW header name and the destination's
            // Template becomes an invalid address, so its rebind fails and the gate
            // holds every registry: the old generation's header rides the old routes.
            reloadable.Set("CredProx:Credentials:contoso:Name", "X-Contoso2");
            reloadable.Set("CredProx:Destinations:acme:Template", "not-an-address");
            reloadable.Reload();

            var second = await client.GetAsync("/acme/x");
            Assert.True(second.StatusCode == HttpStatusCode.OK,
                "body: " + await second.Content.ReadAsStringAsync() + " logs: " + string.Join(" | ", logs));
            Assert.Equal(("contoso-key-value", ""), seen[^1]); // the OLD credential rides the old routes

            // A clean reload restores the destination's Template; everything publishes
            // together and the new generation's header appears.
            reloadable.Set("CredProx:Destinations:acme:Template", "http://upstream.example/acme");
            reloadable.Reload();
            await WaitFor(async () =>
            {
                var probe = await client.GetAsync("/acme/x");
                return probe.StatusCode == HttpStatusCode.OK && seen[^1].Contoso2 == "contoso-key-value";
            });
            Assert.Equal(("", "contoso-key-value"), seen[^1]);
        }
    }

    // The same invariant for connections: a certificate change plus a broken credential
    // serves the OLD certificate at the mTLS upstream; a clean reload serves the new one.
    [Fact]
    public async Task PartiallyFailedReload_ServesTheOldCertificate_AtTheMtlsUpstream()
    {
        using var serverCertificate = TestCertificates.CreateSelfSigned("lease-server");
        var first = TestCertificates.CreateSelfSigned("lease-client-a");
        var second = TestCertificates.CreateSelfSigned("lease-client-b");
        var thumbprints = new List<string?>();
        using var upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(https =>
                {
                    https.ServerCertificate = serverCertificate;
                    https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                    https.AllowAnyClientCertificate();
                })));
                web.ConfigureLogging(l => l.ClearProviders());
                web.Configure(app => app.Run(ctx =>
                {
                    thumbprints.Add(ctx.Connection.ClientCertificate?.Thumbprint);
                    ctx.Response.Headers.Connection = "close";
                    return ctx.Response.WriteAsync("ok");
                }));
            })
            .Start();
        var port = upstream.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.First();
        var url = port.Replace("http://", "https://");

        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Destinations:acme:Template"] = url + "/acme",
            ["CredProx:Connections:contoso:ClientCertificate"] = "secret:contoso-cert",
            ["CredProx:Secrets:contoso-cert"] = TestCertificates.PfxBase64(first),
            ["CredProx:Credentials:contoso:Type"] = "StaticKey",
            ["CredProx:Credentials:contoso:Secret"] = "secret:contoso-key",
            ["CredProx:Credentials:contoso:Name"] = "X-Contoso",
            ["CredProx:Secrets:contoso-key"] = "contoso-key-value",
            ["ReverseProxy:Routes:acme:ClusterId"] = "acme",
            ["ReverseProxy:Routes:acme:Match:Path"] = "/acme/{**catch-all}",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Destination"] = "acme",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Credential"] = "contoso",
            ["ReverseProxy:Clusters:acme:Metadata:CredProx.Connection"] = "contoso",
            ["ReverseProxy:Clusters:acme:Destinations:static:Address"] = url + "/",
        });
        var host = new HostBuilder()
            .ConfigureAppConfiguration(build => build.Add(source))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new TrustingFactory(sp));
            })
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapReverseProxy());
                });
            })
            .Start();
        using (host)
        {
            var reloadable = ((IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>()).Providers
                .OfType<ReloadableMemoryConfigurationProvider>().Single();
            var client = host.GetTestServer().CreateClient();

            var before = await client.GetAsync("/acme/x");
            Assert.Equal(HttpStatusCode.OK, before.StatusCode);
            Assert.Equal(first.Thumbprint, thumbprints[^1]);

            // The certificate secret changes AND the credential breaks: the gate holds
            // every registry, YARP keeps the old cluster config, and the cluster client
            // is never rebuilt — the mTLS upstream still sees the OLD certificate.
            reloadable.Set("CredProx:Secrets:contoso-cert", TestCertificates.PfxBase64(second));
            reloadable.Set("CredProx:Credentials:contoso:Type", "NoSuchType");
            reloadable.Reload();

            var during = await client.GetAsync("/acme/x");
            Assert.Equal(HttpStatusCode.OK, during.StatusCode);
            Assert.Equal(first.Thumbprint, thumbprints[^1]);

            // A clean reload restores the credential; the client rebuilds with the new
            // certificate and the upstream sees it.
            reloadable.Set("CredProx:Credentials:contoso:Type", "StaticKey");
            reloadable.Reload();
            await WaitFor(async () =>
            {
                var probe = await client.GetAsync("/acme/x");
                return probe.StatusCode == HttpStatusCode.OK && thumbprints[^1] == second.Thumbprint;
            });
            Assert.Equal(second.Thumbprint, thumbprints[^1]);
        }
    }

    // The lead's R/R2 scenario at the wire: reload R changes the connection's
    // certificate, the credential's header name AND breaks the destination; reload
    // R2 fixes the destination, changes the certificate again and renames the header
    // again. The connection rebinds after the destination's failure in R, so its R
    // candidate is stale by the time R2 publishes — the served connection must be
    // R2's (the third certificate), never the stale R one, and all three served
    // generations must match at the upstream.
    [Fact]
    public async Task StaleCandidateNeverJoinsTheNewerGenerationsPublish_AtTheWire()
    {
        using var serverCertificate = TestCertificates.CreateSelfSigned("gen-server");
        var cert1 = TestCertificates.CreateSelfSigned("gen-client-1");
        var cert2 = TestCertificates.CreateSelfSigned("gen-client-2");
        var cert3 = TestCertificates.CreateSelfSigned("gen-client-3");
        var observed = new List<(string Path, string? Contoso, string? Contoso2, string? Contoso3, string? Thumbprint)>();
        using var upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseKestrel(o => o.Listen(IPAddress.Loopback, 0, l => l.UseHttps(https =>
                {
                    https.ServerCertificate = serverCertificate;
                    https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                    https.AllowAnyClientCertificate();
                })));
                web.ConfigureLogging(l => l.ClearProviders());
                web.Configure(app => app.Run(ctx =>
                {
                    observed.Add((
                        ctx.Request.Path + ctx.Request.QueryString,
                        ctx.Request.Headers["X-Contoso"].ToString(),
                        ctx.Request.Headers["X-Contoso2"].ToString(),
                        ctx.Request.Headers["X-Contoso3"].ToString(),
                        ctx.Connection.ClientCertificate?.Thumbprint));
                    ctx.Response.Headers.Connection = "close";
                    return ctx.Response.WriteAsync("ok");
                }));
            })
            .Start();
        var port = upstream.Services.GetRequiredService<IServer>()
            .Features.Get<IServerAddressesFeature>()!.Addresses.First();
        var url = port.Replace("http://", "https://");

        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Destinations:acme:Template"] = url + "/acme",
            ["CredProx:Connections:contoso:ClientCertificate"] = "secret:contoso-cert",
            ["CredProx:Secrets:contoso-cert"] = TestCertificates.PfxBase64(cert1),
            ["CredProx:Credentials:contoso:Type"] = "StaticKey",
            ["CredProx:Credentials:contoso:Secret"] = "secret:contoso-key",
            ["CredProx:Credentials:contoso:Name"] = "X-Contoso",
            ["CredProx:Secrets:contoso-key"] = "contoso-key-value",
            ["ReverseProxy:Routes:acme:ClusterId"] = "acme",
            ["ReverseProxy:Routes:acme:Match:Path"] = "/acme/{**catch-all}",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Destination"] = "acme",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Credential"] = "contoso",
            ["ReverseProxy:Clusters:acme:Metadata:CredProx.Connection"] = "contoso",
            ["ReverseProxy:Clusters:acme:Destinations:static:Address"] = url + "/",
        });
        var host = new HostBuilder()
            .ConfigureAppConfiguration(build => build.Add(source))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new TrustingFactory(sp));
            })
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapReverseProxy());
                });
            })
            .Start();
        using (host)
        {
            var reloadable = ((IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>()).Providers
                .OfType<ReloadableMemoryConfigurationProvider>().Single();
            var client = host.GetTestServer().CreateClient();

            var before = await client.GetAsync("/acme/x");
            Assert.Equal(HttpStatusCode.OK, before.StatusCode);
            Assert.Equal((cert1.Thumbprint, "contoso-key-value"), (observed[^1].Thumbprint, observed[^1].Contoso));

            // R: the certificate changes, the header is renamed, and the destination's
            // Template becomes invalid — the destination rebind fails and the gate
            // holds every registry. The connection rebinds after that failure, so its
            // R candidate is the stale one R2 must not publish.
            reloadable.Set("CredProx:Secrets:contoso-cert", TestCertificates.PfxBase64(cert2));
            reloadable.Set("CredProx:Credentials:contoso:Name", "X-Contoso2");
            reloadable.Set("CredProx:Destinations:acme:Template", "not-an-address");
            reloadable.Reload();

            var during = await client.GetAsync("/acme/x");
            Assert.Equal(HttpStatusCode.OK, during.StatusCode);
            Assert.Equal(cert1.Thumbprint, observed[^1].Thumbprint); // the OLD certificate
            Assert.Equal("contoso-key-value", observed[^1].Contoso); // the OLD header

            // R2 changes all three: the destination is fixed under a new path, the
            // certificate changes again, and the header is renamed again. The
            // connection rebinds LAST, so the publish must wait for its candidate —
            // the stale R connection candidate never joins R2's publish, and the
            // served set is wholly R2's. Asserted immediately after the reload: a
            // mixed publish (R2 credential and destination over the stale R
            // connection) would show the SECOND certificate, not the third.
            reloadable.Set("CredProx:Destinations:acme:Template", url + "/acme2");
            reloadable.Set("CredProx:Secrets:contoso-cert", TestCertificates.PfxBase64(cert3));
            reloadable.Set("CredProx:Credentials:contoso:Name", "X-Contoso3");
            reloadable.Reload();

            var afterR2 = await client.GetAsync("/acme/x");
            Assert.Equal(HttpStatusCode.OK, afterR2.StatusCode);
            Assert.Equal(cert3.Thumbprint, observed[^1].Thumbprint); // R2's certificate, not the stale R one
            Assert.Equal("contoso-key-value", observed[^1].Contoso3); // R2's header
            Assert.Contains("/acme2", observed[^1].Path); // R2's destination
        }
    }

    // The invariant the generation-keyed publish depends on: every gated registry
    // pairs with the SAME configuration root, so their candidates share a
    // generation and the publish can complete. A provider wired to a different
    // root would silently never publish; this cell pins the pairing.
    [Fact]
    public void EveryGatedRegistry_PairsWithTheSameConfigurationRoot()
    {
        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Credentials:contoso:Type"] = "StaticKey",
            ["CredProx:Credentials:contoso:Secret"] = "secret:contoso-key",
            ["CredProx:Credentials:contoso:Name"] = "X-Contoso",
            ["CredProx:Secrets:contoso-key"] = "contoso-key-value",
            ["CredProx:Destinations:acme:Template"] = "http://upstream.example/acme",
            ["CredProx:Connections:contoso:ClientCertificate"] = "secret:contoso-cert",
            ["CredProx:Secrets:contoso-cert"] = TestCertificates.PfxBase64(TestCertificates.CreateSelfSigned("pair-cert")),
            ["ReverseProxy:Routes:acme:ClusterId"] = "acme",
            ["ReverseProxy:Routes:acme:Match:Path"] = "/acme/{**catch-all}",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Destination"] = "acme",
            ["ReverseProxy:Routes:acme:Metadata:CredProx.Credential"] = "contoso",
            ["ReverseProxy:Clusters:acme:Metadata:CredProx.Connection"] = "contoso",
            ["ReverseProxy:Clusters:acme:Destinations:static:Address"] = "http://static.example/",
        });
        using var host = new HostBuilder()
            .ConfigureAppConfiguration(build => build.Add(source))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
            })
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app =>
                {
                    app.UseRouting();
                    app.UseEndpoints(endpoints => endpoints.MapReverseProxy());
                });
            })
            .Start();

        var credentials = host.Services.GetRequiredService<CredentialRegistryProvider>().GenerationSource;
        var destinations = host.Services.GetRequiredService<DestinationRegistryProvider>().GenerationSource;
        var connections = host.Services.GetRequiredService<ConnectionRegistryProvider>().GenerationSource;
        Assert.NotNull(credentials);
        Assert.Same(credentials, destinations);
        Assert.Same(credentials, connections);
    }

    // The lead's trace, driven directly: three gated registries over ONE shared
    // configuration root, constructed credential, destination, connection so the
    // root's reload callbacks fire in that order. R1 changes the probe and breaks
    // the destination; the connection rebinds after the failure and its R1
    // candidate is the stale one. R2 fixes everything; the publish must wait for
    // the connection's R2 candidate, so all three serve R2 — never a mix of R2
    // credential/destination over the stale R1 connection.
    [Fact]
    public void GatePublish_NeverMixesAGenerationWithAStaleCandidate()
    {
        var gate = new ReloadHoldGate();
        var source = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["Probe"] = "r0",
        });
        var configuration = (IConfigurationRoot)new ConfigurationBuilder().Add(source).Build();
        var reloadable = (ReloadableMemoryConfigurationProvider)configuration.Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();
        static Gen ReadProbe(IConfiguration configuration) => new(configuration["Probe"]!);
        Func<Gen, Gen> rebind = _ => ReadProbe(configuration);
        Func<Gen, Gen> destinationRebind = _ =>
            configuration["Probe"] == "r1"
                ? throw new InvalidOperationException("destination broken")
                : ReadProbe(configuration);

        var cred = new ReloadingRegistry<Gen>(new Gen("r0"), rebind, new FiringSecretSource(), configuration, _ => { }, _ => { }, gate);
        var dest = new ReloadingRegistry<Gen>(new Gen("r0"), destinationRebind, new FiringSecretSource(), configuration, _ => { }, _ => { }, gate);
        var conn = new ReloadingRegistry<Gen>(new Gen("r0"), rebind, new FiringSecretSource(), configuration, _ => { }, _ => { }, gate);

        // R1: the destination's rebind fails; the gate holds every registry and the
        // connection's R1 candidate is the stale one that waits.
        reloadable.Set("Probe", "r1");
        reloadable.Reload();
        Assert.Equal("r0", cred.Current.Value); // held: nothing serves
        Assert.Equal("r0", dest.Current.Value);
        Assert.Equal("r0", conn.Current.Value);

        // R2: everything rebinds successfully. The publish waits for the connection's
        // R2 candidate; all three then serve R2 together.
        reloadable.Set("Probe", "r2");
        reloadable.Reload();
        Assert.Equal("r2", cred.Current.Value);
        Assert.Equal("r2", dest.Current.Value);
        Assert.Equal("r2", conn.Current.Value); // the stale R1 candidate never joined
    }

    private sealed record Gen(string Value);

    private sealed class InProcessTransportFactory(IServiceProvider services, HttpMessageHandler transport)
        : CredProxForwarderHttpClientFactory(services)
    {
        protected override HttpMessageHandler WrapHandler(
            ForwarderHttpClientContext context, HttpMessageHandler handler)
        {
            handler.Dispose(); // the sockets transport is not used in-process
            return ComposePipeline(context, transport);
        }
    }

    // The mTLS upstream's self-signed server certificate is not in the test host's
    // trust store; the forwarder's handler accepts it so the handshake reaches the
    // client-certificate exchange the cell observes.
    private sealed class TrustingFactory(IServiceProvider services)
        : CredProxForwarderHttpClientFactory(services)
    {
        protected override void ConfigureHandler(ForwarderHttpClientContext context, SocketsHttpHandler handler)
        {
            base.ConfigureHandler(context, handler);
            handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
        }
    }

    private static async Task WaitFor(Func<Task<bool>> condition)
    {
        for (var attempt = 0; attempt < 100; attempt++)
        {
            if (await condition())
            {
                return;
            }
            await Task.Delay(50);
        }
        throw new TimeoutException("the condition never held");
    }
}
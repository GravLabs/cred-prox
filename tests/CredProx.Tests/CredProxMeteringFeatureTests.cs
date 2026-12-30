using System.Net;
using System.Text;
using CredProx;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// fold LOW-3: the metering features' guard branches at unit level — the response
/// feature's early return (no state, short-circuited response, re-run) and the request
/// feature's three body shapes (bodyless, forwarder-owned content whose read stream is
/// refused by design, leg-owned content wrapped through the content with headers copied).
/// The end-to-end legs live in CredProxMeteringPipelineTests; these cells pin the branch
/// decisions the coverage report showed unexecuted.
/// </summary>
[Collection(UsageMetricsIsolation.Name)]
public sealed class CredProxMeteringFeatureTests
{
    private sealed class NotImplementedContent : HttpContent
    {
        // The shape the forwarder's own content presents: handing out no read stream.
        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromException<Stream>(new NotImplementedException("forwarder-owned"));

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            Task.FromException(new NotImplementedException("forwarder-owned"));

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class ThrowingStreamContent : HttpContent
    {
        // An install-path fault (P15's shapes plus one the checker could not reach before):
        // the stream hands out, then throws when pumped — pre-fold this escaped ApplyAsync.
        public ThrowingStreamContent(string mediaType) =>
            Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(mediaType);

        protected override Task<Stream> CreateContentReadStreamAsync() =>
            Task.FromException<Stream>(new InvalidOperationException("install-path witness"));

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            Task.FromException(new InvalidOperationException("install-path witness"));

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    private sealed class FakeProxyFeature : Yarp.ReverseProxy.Model.IReverseProxyFeature
    {
        // This YARP shape: Route is a RouteModel (no accessible RouteState), built from
        // (RouteConfig, ClusterState, HttpTransformer); ClusterState demands a real
        // ClusterModel (ArgumentNullException otherwise) though nothing here is invoked.
        // The metering path reads only Route.Config (metadata + route id), so the rest
        // of the feature stays empty.
        public FakeProxyFeature(IReadOnlyDictionary<string, string> metadata, string routeId = "unit")
        {
            var cluster = new Yarp.ReverseProxy.Model.ClusterModel(
                new Yarp.ReverseProxy.Configuration.ClusterConfig { ClusterId = "unit" },
                new System.Net.Http.HttpMessageInvoker(new System.Net.Http.HttpClientHandler()));
            Route = new Yarp.ReverseProxy.Model.RouteModel(
                new Yarp.ReverseProxy.Configuration.RouteConfig
                {
                    RouteId = routeId,
                    ClusterId = "unit",
                    Match = new Yarp.ReverseProxy.Configuration.RouteMatch(),
                    Metadata = metadata,
                },
                new Yarp.ReverseProxy.Model.ClusterState("unit", cluster),
                Yarp.ReverseProxy.Forwarder.HttpTransformer.Default);
        }

        public Yarp.ReverseProxy.Model.RouteModel Route { get; }
        public Yarp.ReverseProxy.Model.ClusterModel Cluster { get; } = null!;
        public IReadOnlyList<Yarp.ReverseProxy.Model.DestinationState> AllDestinations { get; } = [];
        public IReadOnlyList<Yarp.ReverseProxy.Model.DestinationState> AvailableDestinations { get; set; } = [];
        public Yarp.ReverseProxy.Model.DestinationState? ProxiedDestination { get; set; }
    }

    private static DefaultHttpContext OptedInContext()
    {
        var context = new DefaultHttpContext();
        context.Features.Set<Yarp.ReverseProxy.Model.IReverseProxyFeature>(
            new FakeProxyFeature(new Dictionary<string, string> { ["CredProx.Metering.Usage"] = "anthropic" }));
        return context;
    }

    // A real transient reader for text/event-stream: without a registered reader
    // SelectReader returns null and the peek-install path — the code INFO-1 wraps —
    // is never reached, so the witness cell would pass at any pin (stub-arm trap).
    private static IServiceProvider MeteringServices() =>
        MeteringServices(new CredProxMeteringOptions());

    private static IServiceProvider MeteringServices(CredProxMeteringOptions options) =>
        new ServiceCollection()
            .AddSingleton(new CredProxMeteringReloadGuard(
                new ConfigurationBuilder().Build(),
                NullLogger<CredProxMeteringReloadGuard>.Instance))
            .AddSingleton(options)
            .AddTransient<IUsageReader, AnthropicSseUsageReader>()
            .AddTransient<IUsageReader, AnthropicJsonUsageReader>()
            .BuildServiceProvider();

    private static CredProxMeteringResponseFeature ResponseFeature() =>
        ResponseFeature(NullLogger<CredProxMeteringResponseFeature>.Instance);

    private static CredProxMeteringResponseFeature ResponseFeature(ILogger<CredProxMeteringResponseFeature> logger) =>
        new(MeteringServices(), new CredProxMeteringOptions(), logger);

    private static CredProxMeteringResponseFeature ResponseFeature(
        ILogger<CredProxMeteringResponseFeature> logger, CredProxMeteringOptions options) =>
        new(MeteringServices(options), options, logger);

    // A DefaultHttpContext never runs Response.OnCompleted callbacks (the established
    // finding from AuditRecorderSurvivorTests): CompleteAsync completes the body but
    // nothing executes the registered list, so this stub records it and the cell fires
    // it at the point a real host would — Record runs through the production callback,
    // not a shortcut.
    private sealed class CapturingResponseFeature : IHttpResponseFeature
    {
        public List<Func<Task>> OnCompletedCallbacks { get; } = [];

        public int StatusCode { get; set; } = 200;

        public string? ReasonPhrase { get; set; }

        public IHeaderDictionary Headers { get; set; } = new HeaderDictionary();

        public Stream Body { get; set; } = Stream.Null;

        public bool HasStarted => false;

        public void OnStarting(Func<Task> callback)
        {
        }

        public void OnStarting(Func<object, Task> callback, object state)
        {
        }

        public void OnCompleted(Func<Task> callback) => OnCompletedCallbacks.Add(callback);

        public void OnCompleted(Func<object, Task> callback, object state) =>
            OnCompletedCallbacks.Add(() => callback(state));
    }

    private sealed class CollectingLogger : ILogger<CredProxMeteringResponseFeature>
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Messages.Add(formatter(state, exception));
    }

    [Fact]
    public async Task ResponseFeature_NoPipelineState_ReturnsUnchanged()
    {
        var context = new DefaultHttpContext();
        var bodyBefore = context.Response.Body;

        await ResponseFeature().ApplyAsync(context, default);

        Assert.Same(bodyBefore, context.Response.Body);
        Assert.Null(context.Features.Get<MeteringRequestState>());
    }

    [Fact]
    public async Task ResponseFeature_ShortCircuitedResponse_ReturnsUnchanged()
    {
        var context = new DefaultHttpContext();
        context.Features.Set(new MeteringRequestState());
        context.Features.Set(new CredProxRequestState(context, new HttpRequestMessage())); // no ProxyResponse yet
        var bodyBefore = context.Response.Body;

        await ResponseFeature().ApplyAsync(context, default);

        Assert.Same(bodyBefore, context.Response.Body);
    }

    [Fact]
    public async Task ResponseFeature_RetryAttempt_ReinstallsPeekOnWinningResponse()
    {
        var context = M4Contexts.Create(
            out _,
            new() { ["CredProx.Metering.Usage"] = "anthropic" });
        var state = context.Features.Get<CredProxRequestState>()!;
        var metering = new MeteringRequestState();
        context.Features.Set(metering);
        var feature = ResponseFeature();

        // Attempt one: the discarded 503 carries no usage.
        state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
        {
            Content = new StringContent("down"),
        };
        await feature.ApplyAsync(context, default);
        Assert.NotNull(metering.ResponseBytes);

        // Attempt two: the winning response carries the usage; the peek must be
        // re-installed on it instead of the feature skipping the re-run.
        state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                """{"type":"message","usage":{"input_tokens":11,"output_tokens":7}}""",
                Encoding.UTF8,
                "application/json"),
        };
        await feature.ApplyAsync(context, default);

        Assert.NotNull(metering.Usage);
        Assert.NotNull(metering.UsagePeek);
    }

    [Fact]
    public async Task ResponseFeature_ReRunWithCountingAlreadyInstalled_ReturnsUnchanged()
    {
        var context = new DefaultHttpContext();
        var state = new CredProxRequestState(context, new HttpRequestMessage());
        state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.OK);
        context.Features.Set(state);
        var metering = new MeteringRequestState { ResponseBytes = new CountingWriteStream(context.Response.Body) };
        context.Features.Set(metering);
        var bodyBefore = context.Response.Body;

        await ResponseFeature().ApplyAsync(context, default);

        Assert.Same(bodyBefore, context.Response.Body); // a re-run never re-wraps or re-counts
    }

    [Fact]
    public async Task RequestFeature_AlreadyWrapped_DoesNotReWrap()
    {
        var context = new DefaultHttpContext();
        var content = new StringContent("abc");
        context.Features.Set(new CredProxRequestState(context, new HttpRequestMessage { Content = content }));
        var existing = new MeteringRequestState();
        context.Features.Set(existing);

        await new CredProxMeteringRequestFeature().ApplyAsync(context, default);

        Assert.Same(existing, context.Features.Get<MeteringRequestState>());
        Assert.Same(content, context.Features.Get<CredProxRequestState>()!.ProxyRequest.Content);
    }

    [Fact]
    public async Task RequestFeature_NotACredProxRequest_SkipsQuietly()
    {
        var context = new DefaultHttpContext();

        await new CredProxMeteringRequestFeature().ApplyAsync(context, default);

        Assert.Null(context.Features.Get<MeteringRequestState>());
    }

    [Fact]
    public async Task RequestFeature_BodylessRequest_RecordsZeroWithoutACounter()
    {
        var context = new DefaultHttpContext();
        context.Features.Set(new CredProxRequestState(context, new HttpRequestMessage()));

        await new CredProxMeteringRequestFeature().ApplyAsync(context, default);

        var metering = context.Features.Get<MeteringRequestState>();
        Assert.NotNull(metering);
        Assert.Null(metering!.RequestBytes); // bodyless: zero request bytes, nothing to wrap
    }

    [Fact]
    public async Task RequestFeature_ForwarderOwnedContent_WrapsTheRequestBodyKeepsTheContent()
    {
        var context = new DefaultHttpContext();
        var body = new MemoryStream([1, 2, 3, 4]);
        context.Request.Body = body;
        var content = new NotImplementedContent();
        var state = new CredProxRequestState(context, new HttpRequestMessage { Content = content });
        context.Features.Set(state);

        await new CredProxMeteringRequestFeature().ApplyAsync(context, default);

        Assert.NotSame(body, context.Request.Body); // the pumped body is wrapped
        Assert.IsType<CountingReadStream>(context.Request.Body);
        Assert.Same(content, state.ProxyRequest.Content); // the forwarder's content reference stays
        Assert.NotNull(context.Features.Get<MeteringRequestState>()!.RequestBytes);
    }

    [Fact]
    public async Task RequestFeature_LegOwnedContent_WrapsThroughTheContentCopyingHeaders()
    {
        var context = new DefaultHttpContext();
        var content = new StringContent("payload");
        content.Headers.TryAddWithoutValidation("X-Custom", "keepme");
        var state = new CredProxRequestState(context, new HttpRequestMessage { Content = content });
        context.Features.Set(state);

        await new CredProxMeteringRequestFeature().ApplyAsync(context, default);

        var replacement = state.ProxyRequest.Content!;
        Assert.NotSame(content, replacement);
        Assert.Equal("keepme", Assert.Single(replacement.Headers.GetValues("X-Custom")));
        var bytes = await replacement.ReadAsStreamAsync();
        var buffer = new byte[16];
        var read = await bytes.ReadAsync(buffer);
        Assert.Equal("payload", Encoding.UTF8.GetString(buffer, 0, read)); // every byte preserved
        var counting = context.Features.Get<MeteringRequestState>()!.RequestBytes!;
        Assert.Equal(7, counting.BytesRead);
    }

    [Fact]
    public async Task RefusedReport_LogsOneWarningPerRoutePerProcess()
    {
        // a report above MaxReportedTokensPerField is refused (never metered,
        // never clamped), and the operator sees ONE warning line per route per process —
        // per-response noise would let a hostile upstream spam the log. The feature
        // instance is the process-lifetime singleton, so reusing it across serves is the
        // per-process condition.
        var options = new CredProxMeteringOptions { MaxReportedTokensPerField = 100 };
        var logger = new CollectingLogger();
        var feature = ResponseFeature(logger, options);
        async Task<long?> Serve(string routeId)
        {
            var context = new DefaultHttpContext();
            var responseFeature = new CapturingResponseFeature();
            context.Features.Set<IHttpResponseFeature>(responseFeature);
            context.Response.Body = new MemoryStream();
            context.Features.Set<Yarp.ReverseProxy.Model.IReverseProxyFeature>(
                new FakeProxyFeature(
                    new Dictionary<string, string> { ["CredProx.Metering.Usage"] = "anthropic" },
                    routeId));
            context.Features.Set(new MeteringRequestState());
            var state = new CredProxRequestState(context, new HttpRequestMessage());
            state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """data: {"type":"message_start","message":{"usage":{"input_tokens":4000000000}}}""" + "\n\n",
                    Encoding.UTF8,
                    "text/event-stream"),
            };
            context.Features.Set(state);
            await feature.ApplyAsync(context, default);
            // The forwarder's real move: pump the replaced (peeked) content into the
            // counting body, then complete — completion is what runs Record, via the
            // OnCompleted list the stub holds for DefaultHttpContext's silence.
            await (await state.ProxyResponse.Content.ReadAsStreamAsync()).CopyToAsync(context.Response.Body);
            await context.Response.CompleteAsync();
            foreach (var callback in responseFeature.OnCompletedCallbacks)
            {
                await callback();
            }

            return context.Features.Get<MeteringRequestState>()!.Usage!.InputTokens;
        }

        Assert.Null(await Serve("warn-unit")); // 4e9 > 100: refused, not clamped into the field
        Assert.Equal(1, logger.Messages.Count(m => m.Contains("MaxReportedTokensPerField")));
        await Serve("warn-unit"); // same route again: still exactly one line
        Assert.Equal(1, logger.Messages.Count(m => m.Contains("MaxReportedTokensPerField")));
        await Serve("warn-other"); // a different route earns its own one line
        Assert.Equal(2, logger.Messages.Count(m => m.Contains("MaxReportedTokensPerField")));
        // Exactly one warn-unit line (the other route's line names warn-other, not this one)
        // and it names the route the operator has to go look at.
        Assert.Single(logger.Messages, m => m.Contains("MaxReportedTokensPerField") && m.Contains("warn-unit"));
    }

    [Theory]
    [InlineData("gzip")]
    [InlineData("br")]
    [InlineData("zstd")]
    public async Task EncodedBody_SkipsThePeekCountsTheRequestAndWarnsOncePerRoute(string encoding)
    {
        // A compressed body is not text a usage reader can parse: the peek is skipped, the
        // upstream content stays untouched, byte metering still installs, and the operator
        // gets one warning per route instead of a silent unmetered request.
        var logger = new CollectingLogger();
        var feature = ResponseFeature(logger);
        async Task<(HttpContent Content, CredProxRequestState State, MeteringRequestState Metering)> Serve(string routeId)
        {
            var context = new DefaultHttpContext();
            context.Features.Set<Yarp.ReverseProxy.Model.IReverseProxyFeature>(
                new FakeProxyFeature(
                    new Dictionary<string, string> { ["CredProx.Metering.Usage"] = "anthropic" },
                    routeId));
            var metering = new MeteringRequestState();
            context.Features.Set(metering);
            var state = new CredProxRequestState(context, new HttpRequestMessage());
            var content = new ByteArrayContent([0x1f, 0x8b, 0x08, 0x00]);
            content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json");
            content.Headers.ContentEncoding.Add(encoding);
            state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
            context.Features.Set(state);
            await feature.ApplyAsync(context, default);
            return (content, state, metering);
        }

        var first = await Serve("encoded-unit");
        Assert.Same(first.Content, first.State.ProxyResponse!.Content);
        Assert.Null(first.Metering.Usage);
        Assert.Null(first.Metering.UsagePeek);
        Assert.NotNull(first.Metering.ResponseBytes);
        await Serve("encoded-unit");
        Assert.Single(logger.Messages, m => m.Contains("Content-Encoding") && m.Contains("encoded-unit"));
        await Serve("encoded-other");
        Assert.Equal(2, logger.Messages.Count(m => m.Contains("Content-Encoding")));
    }

    [Fact]
    public async Task IdentityEncoding_StillInstallsThePeek()
    {
        var context = OptedInContext();
        var metering = new MeteringRequestState();
        context.Features.Set(metering);
        var state = new CredProxRequestState(context, new HttpRequestMessage());
        var content = new StringContent("""{"usage":{"input_tokens":1}}""", Encoding.UTF8, "application/json");
        content.Headers.ContentEncoding.Add("identity");
        state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        context.Features.Set(state);

        await ResponseFeature().ApplyAsync(context, default);

        Assert.NotNull(metering.UsagePeek);
    }

    [Fact]
    public async Task PeekInstallFault_KeepsTheResponseAndMetersBytes()
    {
        // fold INFO-1: a throw inside the peek-install path costs token counts only —
        // the response content stays the upstream one, byte metering still installs, and
        // ApplyAsync does not throw. Pre-wrap this escaped into the pipeline.
        var context = OptedInContext();
        context.Features.Set(new MeteringRequestState());
        var state = new CredProxRequestState(context, new HttpRequestMessage());
        var content = new ThrowingStreamContent("text/event-stream");
        state.ProxyResponse = new HttpResponseMessage(HttpStatusCode.OK) { Content = content };
        context.Features.Set(state);
        var logger = new CollectingLogger();

        await ResponseFeature(logger).ApplyAsync(context, default);

        Assert.Same(content, state.ProxyResponse!.Content); // caller's content untouched
        var metering = context.Features.Get<MeteringRequestState>()!;
        Assert.NotNull(metering.ResponseBytes); // bytes still metered
        Assert.Null(metering.Usage); // only the token counts are lost
        Assert.Contains(
            "CredProx usage peek could not be installed; the response is metered without token usage.",
            logger.Messages); // the degrade reaches the log, not the caller
    }
}

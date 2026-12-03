using System.Net;
using System.Security.Cryptography;
using System.Text;
using CredProx;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Xunit;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;

namespace CredProx.Tests;

/// <summary>
/// M61: the caller key from one named query parameter, opted into per caller.
/// Accepted only where enabled and validated exactly like the header path;
/// removed from the outbound URL before the vendor sees it (also duplicate and
/// encoded spellings); never logged and never echoed. With the option absent
/// the request path is the unchanged header path.
/// </summary>
public sealed class CallerAuthQueryParameterTests : IAsyncLifetime
{
    private const string KeyA = "caller-key-alpha";
    private const string KeyB = "caller-key-beta";
    private const string Param = "code";

    private readonly StubHttpHandler _tokenHandler;
    private readonly IHost _upstream;
    private readonly List<string> _upstreamUrls = [];
    private readonly List<string> _outboundUris = [];

    public CallerAuthQueryParameterTests()
    {
        var tokens = new Queue<string>(["token-1", "token-2", "token-3", "token-4"]);
        _tokenHandler = new StubHttpHandler((_, _) =>
            new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(tokens.Dequeue()) });

        _upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(context =>
                {
                    _upstreamUrls.Add(context.Request.Path + context.Request.QueryString);
                    return context.Response.WriteAsync("upstream-ok");
                }));
            })
            .Start();
    }

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        await _upstream.StopAsync();
        _upstream.Dispose();
    }

    // app-a opts into the query-parameter key; app-b does not - its shape is the
    // unchanged header path.
    private static Dictionary<string, string?> CallerEntries() => new()
    {
        ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
        ["CredProx:Callers:app-a:Keys:0:KeyHash"] = Hash(KeyA),
        ["CredProx:Callers:app-a:QueryParameterName"] = Param,
        ["CredProx:Callers:app-b:Keys:0:KeyId"] = "k1",
        ["CredProx:Callers:app-b:Keys:0:KeyHash"] = Hash(KeyB),

        ["CredProx:Destinations:acme:Template"] = "http://upstream.example/",

        ["CredProx:Credentials:contoso:Type"] = "LoginExchange",
        ["CredProx:Credentials:contoso:LoginEndpoint"] = "http://token.example/{partition}/login",
        ["CredProx:Credentials:contoso:Method"] = "POST",
        ["CredProx:Credentials:contoso:Form:User"] = "user-{partition}",
        ["CredProx:Credentials:contoso:Form:Password"] = "secret:{partition}-pass",
        ["CredProx:Credentials:contoso:AttachPrefix"] = "Bearer",
        ["CredProx:Credentials:contoso:Partition:From"] = "caller:",
        ["CredProx:Credentials:contoso:Partition:Allowed:0"] = "app-a",
        ["CredProx:Credentials:contoso:Partition:Allowed:1"] = "app-b",
        ["CredProx:Secrets:app-a-pass"] = "pass-a",
        ["CredProx:Secrets:app-b-pass"] = "pass-b",
    };

    private static readonly RouteConfig AcmeRoute = new()
    {
        RouteId = "acme",
        ClusterId = "acme",
        Match = new RouteMatch { Path = "/api/{**catch-all}" },
        Metadata = new Dictionary<string, string>
        {
            [CredProxMetadata.Destination] = "acme",
            [CredProxMetadata.Credential] = "contoso",
        },
    };

    private static readonly ClusterConfig AcmeCluster = new()
    {
        ClusterId = "acme",
        Destinations = new Dictionary<string, DestinationConfig>
        {
            ["static"] = new() { Address = "http://static.example/" },
        },
    };

    // The library's own log lines only: the host's request log carries the URL — with
    // the query parameter wherever the caller used one — which is the weaker property
    // the option documents (URLs reach proxy and server logs). CredProx's own lines
    // must never hold the key value, and that is what the assertions below pin.
    private static string CredProxLogText(List<(string, string?)> logs) =>
        string.Join("\n", logs
            .Where(l => l.Item1.StartsWith("CredProx", StringComparison.Ordinal))
            .Select(l => l.Item2));

    private sealed class CapturedLinesProvider(List<(string, string?)> logs) : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new Logger(categoryName, logs);

        public void Dispose()
        {
        }

        private sealed class Logger(string category, List<(string, string?)> logs) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel, EventId eventId, TState state, Exception? exception,
                Func<TState, Exception?, string> formatter) =>
                logs.Add((category, formatter(state, exception)));
        }
    }

    private (IHost Host, List<(string, string?)> Logs) StartProxyHost(
        Dictionary<string, string?>? overrides = null)
    {
        var entries = CallerEntries();
        if (overrides is not null)
        {
            foreach (var (key, value) in overrides)
            {
                entries[key] = value;
            }
        }

        var transport = new UriRecordingHandler(
            _upstream.GetTestServer().CreateHandler(), _outboundUris);
        var logs = new List<(string, string?)>();

        var host = new HostBuilder()
            .ConfigureAppConfiguration(build => build.AddInMemoryCollection(entries))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxLoginExchange();
                services.AddCredProxCredentials(context.Configuration);
                services.AddCredProxCallerAuthentication(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy().LoadFromMemory([AcmeRoute], [AcmeCluster])
                    .AddCredProx(context.Configuration);

                services.AddHttpClient(CredProxHttpClientNames.TokenClient)
                    .ConfigurePrimaryHttpMessageHandler(() => _tokenHandler);

                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
            })
            .ConfigureLogging(logging => logging.AddProvider(new CapturedLinesProvider(logs)))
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

        return (host, logs);
    }

    // Records the outbound message's request URI at the wire layer: the in-memory
    // transport drops a bare "?" before the parsed request is built, so the
    // parsed-request capture cannot see an empty query that reached the message.
    private sealed class UriRecordingHandler(HttpMessageHandler inner, List<string> uris)
        : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.RequestUri is { } uri)
            {
                uris.Add(uri.PathAndQuery);
            }

            return base.SendAsync(request, cancellationToken);
        }
    }

    private sealed class StubTransportFactory(IServiceProvider services, HttpMessageHandler transport)
        : CredProxForwarderHttpClientFactory(services)
    {
        protected override HttpMessageHandler WrapHandler(
            ForwarderHttpClientContext context, HttpMessageHandler handler)
        {
            handler.Dispose();
            return ComposePipeline(context, transport);
        }
    }

    private static string Hash(string value) =>
        "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)))
            .ToLowerInvariant();

    [Fact]
    public async Task QueryParameterKey_Accepted_StrippedFromVendorUrl()
    {
        _upstreamUrls.Clear();
        var (host, _) = StartProxyHost();

        var response = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?{Param}={KeyA}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("/api/thing", Assert.Single(_upstreamUrls));
    }

    [Fact]
    public async Task QueryParameterKey_SoleSegment_OutboundMessageUriHasNoTrailingMark()
    {
        _upstreamUrls.Clear();
        _outboundUris.Clear();
        var (host, _) = StartProxyHost();

        var response = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?{Param}={KeyA}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("/api/thing", Assert.Single(_outboundUris));
    }

    [Fact]
    public async Task QueryParameterKey_Refused_WhenCallerDoesNotEnable()
    {
        _upstreamUrls.Clear();
        var (host, _) = StartProxyHost();

        // app-b has no query-parameter option: the same shape is a keyless request.
        var wrongCaller = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?{Param}={KeyB}");
        Assert.Equal(HttpStatusCode.Unauthorized, wrongCaller.StatusCode);

        // a name no caller configured is a keyless request for app-a too.
        var wrongName = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?api-key={KeyA}");
        Assert.Equal(HttpStatusCode.Unauthorized, wrongName.StatusCode);

        Assert.Empty(_upstreamUrls);
        Assert.Empty(_tokenHandler.Requests);
    }

    [Fact]
    public async Task QueryParameterKey_WrongValue_401_ProblemWithoutEcho()
    {
        _upstreamUrls.Clear();
        var (host, logs) = StartProxyHost();

        var response = await host.GetTestClient()
            .GetAsync("http://proxy/api/thing?code=not-a-real-key-value");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("credprox.caller_unauthenticated", body);
        Assert.DoesNotContain("not-a-real-key-value", body, StringComparison.Ordinal);
        Assert.DoesNotContain("code=", body, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-real-key-value", CredProxLogText(logs),
            StringComparison.Ordinal);
        Assert.Empty(_upstreamUrls);
    }

    [Fact]
    public async Task QueryParameterKey_DuplicateName_401_NoForward()
    {
        // an ambiguous presentation is refused, never guessed at.
        _upstreamUrls.Clear();
        var (host, _) = StartProxyHost();

        var response = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?{Param}={KeyA}&{Param}={KeyA}");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(_upstreamUrls);
        Assert.Empty(_tokenHandler.Requests);
    }

    [Fact]
    public async Task QueryParameterKey_HeaderWins_GarbageParamStillStripped()
    {
        // with both shapes present the header wins; the parameter is a presentation
        // detail of the enabled caller and never travels on anyway.
        _upstreamUrls.Clear();
        var (host, _) = StartProxyHost();

        var request = new HttpRequestMessage(HttpMethod.Get,
            $"http://proxy/api/thing?{Param}=ignored-value");
        request.Headers.Add("X-CredProx-Key", KeyA);
        var response = await host.GetTestClient().SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("/api/thing", Assert.Single(_upstreamUrls));
    }

    [Fact]
    public async Task QueryParameterKey_EncodedName_AuthenticatesAndIsStripped()
    {
        // %63ode is 'code' once decoded: the same parameter whatever spelling
        // the client's encoder produced.
        _upstreamUrls.Clear();
        var (host, _) = StartProxyHost();

        var response = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?%63ode={KeyA}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var vendorUrl = Assert.Single(_upstreamUrls);
        Assert.Equal("/api/thing", vendorUrl);
        Assert.DoesNotContain("ode", vendorUrl, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task QueryParameterKey_NeverLogged_OnSuccess()
    {
        _upstreamUrls.Clear();
        var (host, logs) = StartProxyHost();

        var response = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?{Param}={KeyA}&other=kept");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // the untouched sibling parameter still arrives; the key value appears
        // nowhere the vendor or the log can see.
        Assert.Equal("/api/thing?other=kept", Assert.Single(_upstreamUrls));
        Assert.DoesNotContain(KeyA, CredProxLogText(logs), StringComparison.Ordinal);
    }

    [Fact]
    public void QueryParameterKey_EmptyValue_RefusedAtStartup()
    {
        // The registry binds at first use on the real host (host start), exactly as
        // Bind() here: the option's empty form is refused, never treated as absent.
        var entries = CallerEntries();
        entries["CredProx:Callers:app-a:QueryParameterName"] = "";
        var config = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
        var binder = new CallerBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            [new CallerKeyRules()]);

        var ex = Assert.Throws<OptionsValidationException>(() => binder.Bind());

        Assert.Contains(ex.Failures, f => f.Contains("app-a", StringComparison.Ordinal)
            && f.Contains("QueryParameterName", StringComparison.Ordinal));
    }

    [Fact]
    public void QueryParameterKey_UnableToHonour_RefusedAtStartup()
    {
        // a name containing query punctuation can never survive a round trip,
        // so the option is refused where it cannot be honoured.
        var entries = CallerEntries();
        entries["CredProx:Callers:app-a:QueryParameterName"] = "bad&name";
        var config = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
        var binder = new CallerBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            [new CallerKeyRules()]);

        var ex = Assert.Throws<OptionsValidationException>(() => binder.Bind());

        Assert.Contains(ex.Failures, f => f.Contains("bad&name", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("api key")]
    [InlineData("api+key")]
    [InlineData("api%20key")]
    public void QueryParameterName_NeedsEncoding_RefusedAtStartup(string declared)
    {
        // a name that must be percent-encoded on the wire can be read as two different
        // segments by the handler's parsed-query lookup and the strip's segment decode:
        // one arm authenticates while the other forwards the key. The binder closes the
        // class — URL-unreserved characters only; the strip's parser-parity decode is
        // the belt (see QueryParameterKeyStripFeature).
        var entries = CallerEntries();
        entries["CredProx:Callers:app-a:QueryParameterName"] = declared;
        var config = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
        var binder = new CallerBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            [new CallerKeyRules()]);

        var ex = Assert.Throws<OptionsValidationException>(() => binder.Bind());

        Assert.Contains(ex.Failures, f => f.Contains(declared, StringComparison.Ordinal)
            && f.Contains("unreserved", StringComparison.Ordinal));
    }

    [Fact]
    public void QueryParameterName_Padded_RefusedAtStartup()
    {
        // the padded form is its own refusal: a name matched verbatim admits nobody
        // once the client trims it on the way out.
        var entries = CallerEntries();
        entries["CredProx:Callers:app-a:QueryParameterName"] = " code";
        var config = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
        var binder = new CallerBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            [new CallerKeyRules()]);

        var ex = Assert.Throws<OptionsValidationException>(() => binder.Bind());

        Assert.Contains(ex.Failures, f => f.Contains("whitespace", StringComparison.Ordinal));
    }

    [Fact]
    public void QueryParameterName_AllFourPunctuationCharacters_Binds()
    {
        // The unreserved set admits '-', '.', '_' and '~' — every one of them must
        // pass, or the validator is secretly narrower than the documented set.
        var entries = CallerEntries();
        entries["CredProx:Callers:app-a:QueryParameterName"] = "a-b.c_d~1";
        var config = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
        var binder = new CallerBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            [new CallerKeyRules()]);

        var registry = binder.Bind();

        Assert.NotNull(registry);
    }

    [Fact]
    public async Task QueryParameterKey_TwoCallers_CandidateIsOrdinalFirstNotConfigOrder()
    {
        // app-b opts in as 'api-key', app-a stays 'code'. Ordinal order puts 'api-key'
        // first, so the candidate is the one app-b configured even though app-a is
        // configured first — the sort, not the registry walk order, picks it.
        _upstreamUrls.Clear();
        var (host, _) = StartProxyHost(new Dictionary<string, string?>
        {
            ["CredProx:Callers:app-b:QueryParameterName"] = "api-key",
        });

        var response = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?api-key={KeyB}&{Param}={KeyA}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        // app-b resolved (its name won), so its own name is the one stripped.
        Assert.Equal($"/api/thing?{Param}={KeyA}", Assert.Single(_upstreamUrls));
    }

    [Fact]
    public async Task QueryParameterKey_RequestWithoutQuery_ForwardsUntouched()
    {
        // A configured caller on a keyless query shape must not make the strip step
        // read a null query — the header path still forwards byte-for-byte.
        _upstreamUrls.Clear();
        var (host, _) = StartProxyHost();

        var request = new HttpRequestMessage(HttpMethod.Get, "http://proxy/api/thing");
        request.Headers.Add("X-CredProx-Key", KeyA);
        var response = await host.GetTestClient().SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("/api/thing", Assert.Single(_upstreamUrls));
    }

    [Fact]
    public async Task QueryParameterKey_ValuelessSegment_IsPreservedAndKeyStillStripped()
    {
        // A flag segment carries no '=', and it is not the configured name, so it
        // rides on untouched while the key segment is removed.
        _upstreamUrls.Clear();
        var (host, _) = StartProxyHost();

        var response = await host.GetTestClient()
            .GetAsync($"http://proxy/api/thing?flag&{Param}={KeyA}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("/api/thing?flag", Assert.Single(_upstreamUrls));
    }
}

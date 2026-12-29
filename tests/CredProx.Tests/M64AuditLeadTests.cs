using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CredProx;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using Xunit;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;

namespace CredProx.Tests;

/// <summary>
/// The four needs-validation leads from the release security audit, each
/// settled by a deterministic test on the current code before any fix. Lead 1
/// (held inbound windows), lead 3 (pause waiters) and lead 4 (aggregate body
/// cap) live here; lead 2 (authorize_url normalization) is a theory inside
/// CredentialAttachFeatureTests, which owns the consent harness.
/// </summary>
public sealed class M64CallerBudgetHeldInboundTests : IAsyncLifetime
{
    private const string KeyA = "caller-key-alpha";
    private const string Cluster = "acme";

    private IHost _upstream = null!;
    private readonly List<string> _upstreamPaths = [];
    private readonly List<string> _upstreamBodies = [];
    private readonly List<string?> _proxyLogs = [];

    public Task InitializeAsync()
    {
        _upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(async context =>
                {
                    _upstreamPaths.Add(context.Request.Path.ToString());
                    _upstreamBodies.Add(await new StreamReader(context.Request.Body, Encoding.UTF8).ReadToEndAsync());
                    context.Response.StatusCode = StatusCodes.Status200OK;
                    await context.Response.WriteAsync("upstream");
                }));
            })
            .Start();
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        await _upstream.StopAsync();
        _upstream.Dispose();
    }

    private static string Hash(string keyValue) =>
        "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(keyValue))).ToLowerInvariant();

    private static Dictionary<string, string?> Entries() => new()
    {
        ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
        ["CredProx:Callers:app-a:Keys:0:KeyHash"] = Hash(KeyA),
        ["CredProx:Destinations:acme:Template"] = "http://upstream.example/",
        ["CredProx:Credentials:contoso:Type"] = "LoginExchange",
        ["CredProx:Credentials:contoso:LoginEndpoint"] = "http://token.example/{partition}/login",
        ["CredProx:Credentials:contoso:Method"] = "POST",
        ["CredProx:Credentials:contoso:Form:User"] = "user-{partition}",
        ["CredProx:Credentials:contoso:Form:Password"] = "secret:{partition}-pass",
        ["CredProx:Credentials:contoso:AttachPrefix"] = "Bearer",
        ["CredProx:Credentials:contoso:Partition:From"] = "caller:",
        ["CredProx:Credentials:contoso:Partition:Allowed:0"] = "app-a",
        ["CredProx:Secrets:app-a-pass"] = "pass-a",
        // The budget: ten permits a minute, and at most two held inbound windows
        // per caller at once.
        ["CredProx:Callers:app-a:Limits:PermitsPerInterval"] = "10",
        ["CredProx:Callers:app-a:Limits:Interval"] = "00:01:00",
        ["CredProx:Callers:app-a:Limits:MaxHeldInbound"] = "2",
    };

    private static readonly RouteConfig AcmeRoute = new()
    {
        RouteId = "acme",
        ClusterId = Cluster,
        Match = new RouteMatch { Path = "/api/{**catch-all}" },
        // No credential on the route: the test isolates the budget stage, and the
        // stalled-body requests must not touch the credential seam at all.
        Metadata = new Dictionary<string, string>
        {
            [CredProxMetadata.Destination] = "acme",
        },
    };

    private static readonly ClusterConfig AcmeCluster = new()
    {
        ClusterId = Cluster,
        Destinations = new Dictionary<string, DestinationConfig>
        {
            ["static"] = new() { Address = "http://static.example/" },
        },
    };

    private IHost StartProxyHost()
    {
        var transport = _upstream.GetTestServer().CreateHandler();
        return new HostBuilder()
            .ConfigureAppConfiguration(build => build.AddInMemoryCollection(Entries()))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxLoginExchange();
                services.AddCredProxCredentials(context.Configuration);
                services.AddCredProxCallerAuthentication(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy().LoadFromMemory([AcmeRoute], [AcmeCluster]).AddCredProx(context.Configuration);
                services.AddHttpClient(CredProxHttpClientNames.TokenClient)
                    .ConfigurePrimaryHttpMessageHandler(() => new TokenHandler());
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
            })
            .ConfigureLogging(logging => logging.AddProvider(new CapturingLoggerProvider(_proxyLogs)))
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
    }

    private string Logs() => string.Join(Environment.NewLine, _proxyLogs);

    /// <summary>A request body that never finishes until the test releases it: the
    /// inbound window stays held while the body is still arriving.</summary>
    private sealed class StalledContent(TaskCompletionSource<bool> release) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await release.Task.ConfigureAwait(false);
            await stream.WriteAsync(Encoding.UTF8.GetBytes("stalled-body")).ConfigureAwait(false);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 12;
            return true;
        }
    }

    [Fact]
    public async Task HeldInboundWindows_AreBounded_ThirdConcurrentStalledRequestIs429()
    {
        using var host = StartProxyHost();
        var client = host.GetTestClient();
        var releases = Enumerable.Range(0, 3).Select(_ => new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously)).ToArray();

        var requests = releases
            .Select(release =>
            {
                var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/api/thing");
                request.Headers.Add("X-CredProx-Key", KeyA);
                request.Content = new StalledContent(release);
                return client.SendAsync(request);
            })
            .ToArray();

        // One of the three concurrent requests must be refused at the budget stage
        // while the other two still hold their inbound windows; which one loses the
        // increment race is not fixed, so the assertion is "exactly one refused".
        var refusedTask = await Task.WhenAny(requests).WaitAsync(TimeSpan.FromSeconds(10));
        var refused = await refusedTask;
        var body = await refused.Content.ReadAsStringAsync();
        if (refused.StatusCode != HttpStatusCode.TooManyRequests)
        {
            Assert.Fail($"refused={refused.StatusCode} body={body} logs={Logs()}");
        }

        Assert.Contains("credprox.caller_throttled", body, StringComparison.Ordinal);
        Assert.Equal(1, requests.Count(r => r.IsCompleted));
        // The two held windows are still open: their responses have not completed,
        // even though the forwarder has already begun sending their headers.

        foreach (var release in releases)
        {
            release.TrySetResult(true);
        }

        var held = await Task.WhenAll(requests.Where(r => !ReferenceEquals(r, refusedTask)).Select(r => r.WaitAsync(TimeSpan.FromSeconds(10))));
        if (held.Any(r => r.StatusCode != HttpStatusCode.OK) || _upstreamBodies.Count != 2)
        {
            Assert.Fail($"held={string.Join(",", held.Select(r => (int)r.StatusCode))} paths={string.Join(",", _upstreamPaths)} bodies={string.Join("|", _upstreamBodies)}");
        }

        Assert.All(held, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        // Both held windows reached the upstream with their whole stalled body.
        Assert.Equal(2, _upstreamBodies.Count);
    }

    private sealed class TokenHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"access_token":"token-1","expires_in":3600,"token_type":"Bearer"}""",
                    Encoding.UTF8, "application/json"),
            });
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
}

/// <summary>
/// The held-window bound's default is the larger of the constant floor and the
/// caller's effective per-window budget for the cluster; an explicit value still
/// wins and zero still disables. Each case is two-sided: the bound admits exactly
/// the default and refuses one more.
/// </summary>
public sealed class M64HeldBoundDefaultTests : IAsyncLifetime
{
    private const string KeyA = "caller-key-alpha";

    private IHost _upstream = null!;

    // Concurrent: hundreds of stalled requests reach the upstream at once, and a plain
    // List loses entries under that contention.
    private readonly System.Collections.Concurrent.ConcurrentBag<string> _upstreamBodies = new();

    public Task InitializeAsync()
    {
        _upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(async context =>
                {
                    _upstreamBodies.Add(await new StreamReader(context.Request.Body, Encoding.UTF8).ReadToEndAsync());
                    context.Response.StatusCode = StatusCodes.Status200OK;
                    await context.Response.WriteAsync("upstream");
                }));
            })
            .Start();
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        await _upstream.StopAsync();
        _upstream.Dispose();
    }

    private static string Hash(string keyValue) =>
        "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(keyValue))).ToLowerInvariant();

    private static Dictionary<string, string?> Entries(int permits, int? maxHeld)
    {
        var entries = new Dictionary<string, string?>
        {
            ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
            ["CredProx:Callers:app-a:Keys:0:KeyHash"] = Hash(KeyA),
            ["CredProx:Destinations:acme:Template"] = "http://upstream.example/",
            ["CredProx:Callers:app-a:Limits:PermitsPerInterval"] = permits.ToString(),
            ["CredProx:Callers:app-a:Limits:Interval"] = "00:01:00",
        };
        if (maxHeld is not null)
        {
            entries["CredProx:Callers:app-a:Limits:MaxHeldInbound"] = maxHeld.Value.ToString();
        }

        return entries;
    }

    private IHost StartProxyHost(Dictionary<string, string?> entries)
    {
        var transport = _upstream.GetTestServer().CreateHandler();
        var route = new RouteConfig
        {
            RouteId = "acme",
            ClusterId = "acme",
            Match = new RouteMatch { Path = "/api/{**catch-all}" },
            Metadata = new Dictionary<string, string> { [CredProxMetadata.Destination] = "acme" },
        };
        var cluster = new ClusterConfig
        {
            ClusterId = "acme",
            Destinations = new Dictionary<string, DestinationConfig>
            {
                ["static"] = new() { Address = "http://static.example/" },
            },
        };

        return new HostBuilder()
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
                services.AddReverseProxy().LoadFromMemory([route], [cluster]).AddCredProx(context.Configuration);
                services.AddHttpClient(CredProxHttpClientNames.TokenClient)
                    .ConfigurePrimaryHttpMessageHandler(() => new TokenHandler());
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
            })
            .ConfigureLogging(logging => logging.AddProvider(new CapturingLoggerProvider([])))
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
    }

    private sealed class StalledContent(TaskCompletionSource<bool> release) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await release.Task.ConfigureAwait(false);
            await stream.WriteAsync(Encoding.UTF8.GetBytes("stalled-body")).ConfigureAwait(false);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 12;
            return true;
        }
    }

    private sealed class TokenHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"access_token":"token-1","expires_in":3600,"token_type":"Bearer"}""",
                    Encoding.UTF8, "application/json"),
            });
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

    /// <summary>Sends <paramref name="concurrent"/> stalled requests at a caller whose
    /// held bound defaults from a budget of <paramref name="permits"/> (or an explicit
    /// <paramref name="maxHeld"/>); asserts exactly one refusal and
    /// <paramref name="expectedHeld"/> held windows reaching the upstream whole.</summary>
    private async Task AssertBoundHoldsAsync(int permits, int? maxHeld, int concurrent, int expectedHeld)
    {
        using var host = StartProxyHost(Entries(permits, maxHeld));
        var client = host.GetTestClient();
        var releases = Enumerable.Range(0, concurrent)
            .Select(_ => new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously))
            .ToArray();

        var requests = releases
            .Select(release =>
            {
                var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/api/thing");
                request.Headers.Add("X-CredProx-Key", KeyA);
                request.Content = new StalledContent(release);
                return client.SendAsync(request);
            })
            .ToArray();

        var refusedTask = await Task.WhenAny(requests).WaitAsync(TimeSpan.FromSeconds(30));
        var refused = await refusedTask;
        var body = await refused.Content.ReadAsStringAsync();
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);
        Assert.Contains("credprox.caller_throttled", body, StringComparison.Ordinal);
        Assert.Equal(1, requests.Count(r => r.IsCompleted));

        foreach (var release in releases)
        {
            release.TrySetResult(true);
        }

        var held = await Task.WhenAll(requests.Where(r => !ReferenceEquals(r, refusedTask)).Select(r => r.WaitAsync(TimeSpan.FromSeconds(30))));
        Assert.All(held, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        Assert.Equal(expectedHeld, _upstreamBodies.Count);
    }

    [Fact]
    public Task BudgetAboveFloor_HoldsTheBudgetAndRefusesOneMore() =>
        AssertBoundHoldsAsync(1000, null, 1001, 1000);

    // The budget sits exactly at the floor: the held bound is 256, and the 257th
    // request is refused. A smaller budget would be confounded by the window limiter,
    // which refuses on the same admission path before the held bound matters.
    [Fact]
    public Task BudgetAtFloor_KeepsTheFloorAndRefusesOneMore() =>
        AssertBoundHoldsAsync(256, null, 257, 256);

    [Fact]
    public Task ExplicitBoundWinsOverABiggerBudget() =>
        AssertBoundHoldsAsync(1000, 50, 51, 50);

    [Fact]
    public async Task ZeroDisables_EveryStalledRequestIsHeld()
    {
        using var host = StartProxyHost(Entries(1000, 0));
        var client = host.GetTestClient();
        var releases = Enumerable.Range(0, 3)
            .Select(_ => new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously))
            .ToArray();
        var requests = releases
            .Select(release =>
            {
                var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/api/thing");
                request.Headers.Add("X-CredProx-Key", KeyA);
                request.Content = new StalledContent(release);
                return client.SendAsync(request);
            })
            .ToArray();

        await Task.Delay(200);
        Assert.Equal(0, requests.Count(r => r.IsCompleted)); // nothing refused while the bound is off

        foreach (var release in releases)
        {
            release.TrySetResult(true);
        }

        var held = await Task.WhenAll(requests.Select(r => r.WaitAsync(TimeSpan.FromSeconds(30))));
        Assert.All(held, r => Assert.Equal(HttpStatusCode.OK, r.StatusCode));
        Assert.Equal(3, _upstreamBodies.Count);
    }

    [Fact]
    public void Helper_BudgetAboveFloor_ReturnsTheBudget()
    {
        var limits = new CallerLimits { PermitsPerInterval = 1000, Interval = TimeSpan.FromMinutes(1) };
        Assert.Equal(1000, CallerBudgetFeature.EffectiveMaxHeldInbound(limits, null));
    }

    [Fact]
    public void Helper_BudgetBelowFloor_ReturnsTheFloor()
    {
        var limits = new CallerLimits { PermitsPerInterval = 10, Interval = TimeSpan.FromMinutes(1) };
        Assert.Equal(CallerLimits.DefaultMaxHeldInbound, CallerBudgetFeature.EffectiveMaxHeldInbound(limits, null));
    }

    [Fact]
    public void Helper_ExplicitBoundWins()
    {
        var limits = new CallerLimits { PermitsPerInterval = 1000, Interval = TimeSpan.FromMinutes(1), MaxHeldInbound = 50 };
        Assert.Equal(50, CallerBudgetFeature.EffectiveMaxHeldInbound(limits, null));
    }

    [Fact]
    public void Helper_PerClusterOverrideChangesThatClusterOnly()
    {
        var limits = new CallerLimits { PermitsPerInterval = 1000, Interval = TimeSpan.FromMinutes(1) };
        limits.Clusters["acme"] = new CallerClusterLimits { PermitsPerInterval = 5 };
        Assert.Equal(1000, CallerBudgetFeature.EffectiveMaxHeldInbound(limits, null));
        Assert.Equal(256, CallerBudgetFeature.EffectiveMaxHeldInbound(limits, "acme"));
    }

    [Fact]
    public void Helper_ZeroDisables()
    {
        var limits = new CallerLimits { PermitsPerInterval = 1000, Interval = TimeSpan.FromMinutes(1), MaxHeldInbound = 0 };
        Assert.Equal(0, CallerBudgetFeature.EffectiveMaxHeldInbound(limits, null));
    }
}

/// <summary>
/// A caller key sent as a query parameter in a different letter case is authenticated
/// (the reader's query collection is case-insensitive) and must be stripped from the
/// outbound URL the same way the exact case is; the presented key value is registered
/// as an injected secret so a vendor echo of it is scrubbed.
/// </summary>
public sealed class M64QueryKeyCaseStripTests : IAsyncLifetime
{
    private const string KeyA = "caller-key-alpha";

    private readonly List<string> _upstreamQueries = [];
    private readonly List<string> _upstreamBodies = [];
    private IHost _upstream = null!;

    public Task InitializeAsync()
    {
        _upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(async context =>
                {
                    _upstreamQueries.Add(context.Request.QueryString.Value ?? string.Empty);
                    var echoed = "echo:" + context.Request.QueryString.Value;
                    _upstreamBodies.Add(echoed);
                    context.Response.StatusCode = StatusCodes.Status200OK;
                    await context.Response.WriteAsync(echoed);
                }));
            })
            .Start();
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        await _upstream.StopAsync();
        _upstream.Dispose();
    }

    private static string Hash(string keyValue) =>
        "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(keyValue))).ToLowerInvariant();

    private IHost StartProxyHost()
    {
        var transport = _upstream.GetTestServer().CreateHandler();
        var entries = new Dictionary<string, string?>
        {
            ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
            ["CredProx:Callers:app-a:Keys:0:KeyHash"] = Hash(KeyA),
            ["CredProx:Callers:app-a:QueryParameterName"] = "api_key",
            ["CredProx:Destinations:acme:Template"] = "http://upstream.example/",
        };
        var route = new RouteConfig
        {
            RouteId = "acme",
            ClusterId = "acme",
            Match = new RouteMatch { Path = "/api/{**catch-all}" },
            Metadata = new Dictionary<string, string> { [CredProxMetadata.Destination] = "acme" },
        };
        var cluster = new ClusterConfig
        {
            ClusterId = "acme",
            Destinations = new Dictionary<string, DestinationConfig>
            {
                ["static"] = new() { Address = "http://static.example/" },
            },
        };

        return new HostBuilder()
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
                services.AddReverseProxy().LoadFromMemory([route], [cluster]).AddCredProx(context.Configuration);
                services.AddHttpClient(CredProxHttpClientNames.TokenClient)
                    .ConfigurePrimaryHttpMessageHandler(() => new TokenHandler());
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
            })
            .ConfigureLogging(logging => logging.AddProvider(new CapturingLoggerProvider([])))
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
    }

    private sealed class TokenHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"access_token":"token-1","expires_in":3600,"token_type":"Bearer"}""",
                    Encoding.UTF8, "application/json"),
            });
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

    [Theory]
    [InlineData("?API_KEY=" + KeyA)]
    [InlineData("?Api_Key=" + KeyA)]
    [InlineData("?api_key=" + KeyA)]
    public async Task CaseVariantQueryKey_IsAuthenticatedAndStripped(string query)
    {
        using var host = StartProxyHost();
        var response = await host.GetTestClient().GetAsync("http://proxy/api/thing" + query).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Single(_upstreamQueries);
        Assert.DoesNotContain("api_key", _upstreamQueries[0], StringComparison.OrdinalIgnoreCase);
        // The presented key is an injected secret: the vendor's echo is scrubbed.
        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain(KeyA, body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task DuplicateCaseVariants_AreBothStripped()
    {
        using var host = StartProxyHost();
        var request = new HttpRequestMessage(HttpMethod.Get, "http://proxy/api/thing?api_key=" + KeyA + "&API_KEY=" + KeyA);
        request.Headers.Add("X-CredProx-Key", KeyA); // the header authenticates; the query duplicates are stripped
        var response = await host.GetTestClient().SendAsync(request).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Single(_upstreamQueries);
        Assert.DoesNotContain("api_key", _upstreamQueries[0], StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task ExactCaseQueryKey_StillStrips()
    {
        using var host = StartProxyHost();
        var response = await host.GetTestClient().GetAsync("http://proxy/api/thing?api_key=" + KeyA).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Single(_upstreamQueries);
        Assert.DoesNotContain("api_key", _upstreamQueries[0], StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// The held-window counter stays exact across an extra release: a bound that underflows
/// would admit one request too many on the next window.
/// </summary>
public sealed class M64HeldCounterBalanceTests
{
    [Fact]
    public void HeldCounter_ExtraRelease_DoesNotUnderflow_TheBoundStaysExact()
    {
        var registry = new CallerBudgetRegistry(new FakeTimeProvider());
        // Permits leave room in the rate window; the bound under test is the held count.
        Assert.True(registry.TryBegin("app-a", "*", 10, TimeSpan.FromMinutes(1), 1, out _));
        registry.End("app-a", "*");
        registry.End("app-a", "*"); // an extra release must not take the count negative
        Assert.True(registry.TryBegin("app-a", "*", 10, TimeSpan.FromMinutes(1), 1, out _));
        Assert.False(registry.TryBegin("app-a", "*", 10, TimeSpan.FromMinutes(1), 1, out _));
    }
}

/// <summary>
/// callers waiting out a vendor pause precede limiter acquisition, so
/// QueueLimit never counted them. The bound is a named per-cluster option; the test
/// schedules PauseUntil(now+3s) with QueueLimit=1 and five concurrent SendAsync
/// against a pass-through inner handler on a fake clock.
/// </summary>
public sealed class M64ThrottlePauseWaiterTests
{
    private const string Cluster = "cluster-a";

    [Fact]
    public async Task PauseWaiters_AreBounded_OnlyTheBoundWait_WhileTheRestAre429()
    {
        var fake = new FakeTimeProvider();
        var options = new ThrottleOptions
        {
            PermitsPerInterval = 1,
            Interval = TimeSpan.FromSeconds(1),
            QueueLimit = 1,
            MaxQueueWait = TimeSpan.FromSeconds(5),
        };
        // The bound is bound from configuration, not set in code, so the same test
        // compiles and runs against the unfixed source (where the key binds to
        // nothing and the waiters stay uncounted).
        new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["CredProx:Throttling:MaxPauseWaiters"] = "1" })
            .Build()
            .GetSection("CredProx:Throttling")
            .Bind(options);
        var transport = new CountingTransport();
        var registry = new ClusterThrottleRegistry(options, fake);
        var handler = new ThrottleHandler(new TailHandler(transport), registry.GetOrCreate(Cluster), Cluster, fake);
        registry.GetOrCreate(Cluster).PauseUntil(fake.GetUtcNow() + TimeSpan.FromSeconds(3));

        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        var requests = Enumerable.Range(0, 5)
            .Select(_ => client.GetAsync("https://vendor.example/api"))
            .ToArray();

        // One second into the three-second pause: the bound of one waiter is already
        // waiting, the other four were refused at the pause door.
        await AdvanceUntilAsync(fake, () => requests.Count(r => r.IsCompleted) >= 4, "the four refusals");
        var completed = await Task.WhenAll(requests.Where(r => r.IsCompleted));
        Assert.Equal(4, completed.Length);
        foreach (var response in completed)
        {
            Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
            Assert.Equal("credprox.throttled", await ReadProblemCodeAsync(response));
        }
        Assert.Equal(0, transport.Arrivals);

        // Past the pause the one waiter is forwarded; the queue admits it alone.
        await AdvanceUntilAsync(fake, () => requests.Count(r => r.IsCompleted) == 5, "the last response");
        var all = await Task.WhenAll(requests);
        var forwarded = all.First(r => r.StatusCode == HttpStatusCode.OK);
        Assert.Equal(1, transport.Arrivals);
    }

    private static async Task AdvanceUntilAsync(FakeTimeProvider time, Func<bool> condition, string what)
    {
        var start = time.GetUtcNow();
        var horizon = TimeSpan.FromSeconds(30);
        while (!condition())
        {
            Assert.True(time.GetUtcNow() - start < horizon, $"gave up advancing fake time while waiting for {what}.");
            time.Advance(TimeSpan.FromMilliseconds(50));
            await Task.Yield();
        }
    }

    private static async Task<string> ReadProblemCodeAsync(HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return document.RootElement.GetProperty("extensions").GetProperty("code").GetString()!;
    }

    private sealed class CountingTransport : HttpMessageHandler
    {
        private int _arrivals;
        public int Arrivals => Volatile.Read(ref _arrivals);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _arrivals);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("ok") });
        }
    }

    private sealed class TailHandler(HttpMessageHandler inner) : DelegatingHandler
    {
        private readonly HttpMessageInvoker _invoker = new(inner);
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            _invoker.SendAsync(request, cancellationToken);
    }
}

/// <summary>
/// the body cap is per stream, so N concurrent measured bodies each just
/// under the cap are all held at once. The aggregate bound is a named core option;
/// the test runs three concurrent dribbled bodies of 63 bytes against a 64-byte
/// per-stream cap and a 128-byte aggregate.
/// </summary>
public sealed class M64AggregateBodyCapTests : IAsyncLifetime
{
    private readonly List<string> _upstreamBodies = [];
    private IHost _upstream = null!;

    public Task InitializeAsync()
    {
        _upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(async context =>
                {
                    _upstreamBodies.Add(await new StreamReader(context.Request.Body, Encoding.UTF8).ReadToEndAsync());
                    context.Response.StatusCode = StatusCodes.Status200OK;
                    await context.Response.WriteAsync("upstream");
                }));
            })
            .Start();
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        await _upstream.StopAsync();
        _upstream.Dispose();
    }

    private static Dictionary<string, string?> Entries() => new()
    {
        ["CredProx:Destinations:vendor:Template"] = "http://upstream.invalid/",
        ["CredProx:Credentials:signer:Type"] = "Hmac",
        ["CredProx:Credentials:signer:Secret"] = "secret:hmac-key",
        ["CredProx:Credentials:signer:Algorithm"] = "SHA256",
        ["CredProx:Credentials:signer:Encoding"] = "HexLower",
        ["CredProx:Credentials:signer:Components:0"] = "method",
        ["CredProx:Credentials:signer:Components:1"] = "path",
        ["CredProx:Credentials:signer:Components:2"] = "timestamp",
        ["CredProx:Credentials:signer:Components:3"] = "bodyHash",
        ["CredProx:Credentials:signer:Separator"] = "\n",
        ["CredProx:Credentials:signer:TimestampFormat"] = "UnixSeconds",
        ["CredProx:Credentials:signer:SignatureHeader"] = "X-Signature",
        ["CredProx:Credentials:signer:TimestampHeader"] = "X-Timestamp",
        ["CredProx:Credentials:signer:BufferBody"] = "true",
        ["CredProx:Credentials:signer:MaxBodyBytes"] = "64",
        ["CredProx:Secrets:hmac-key"] = "cap-shared-key",
        // at most 128 measured bytes in flight across the instance.
        ["CredProx:MaxAggregateBodyBytes"] = "128",
    };

    private static readonly RouteConfig ApiRoute = new()
    {
        RouteId = "api",
        ClusterId = "vendor",
        Match = new RouteMatch { Path = "/api/{**catch-all}" },
        Metadata = new Dictionary<string, string>
        {
            [CredProxMetadata.Destination] = "vendor",
            [CredProxMetadata.Credential] = "signer",
        },
    };

    private static readonly ClusterConfig VendorCluster = new()
    {
        ClusterId = "vendor",
        Destinations = new Dictionary<string, DestinationConfig>
        {
            ["static"] = new() { Address = "http://upstream.invalid/" },
        },
    };

    private IHost StartProxyHost(Dictionary<string, string?>? entries = null)
    {
        var transport = _upstream.GetTestServer().CreateHandler();
        return new HostBuilder()
            .ConfigureAppConfiguration(build => build.AddInMemoryCollection(entries ?? Entries()))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxHmac();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy().LoadFromMemory([ApiRoute], [VendorCluster]).AddCredProx(context.Configuration);
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
            })
            .ConfigureLogging(logging => logging.AddProvider(new CapturingLoggerProvider([])))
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
    }

    /// <summary>A body that dribbles seven chunks of nine bytes, releasing all three
    /// streams together only after every one has written its first chunk, so the
    /// measured reads genuinely overlap.</summary>
    private sealed class DribbleStream(int chunks, int chunkSize, TaskCompletionSource<bool> gate) : Stream
    {
        private int _written;
        private readonly byte[] _payload = Encoding.UTF8.GetBytes(new string('q', chunks * chunkSize));

        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => _payload.Length;
        public override long Position { get => _written; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_written >= _payload.Length)
            {
                return 0;
            }

            await gate.Task.ConfigureAwait(false);
            var take = Math.Min(chunkSize, buffer.Length);
            _payload.AsMemory(_written, take).CopyTo(buffer);
            _written += take;
            return take;
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
    }

    [Fact]
    public async Task AggregateCap_Holds_ThirdConcurrentMeasuredBodyIs413()
    {
        using var host = StartProxyHost();
        var client = host.GetTestClient();
        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var requests = Enumerable.Range(0, 3)
            .Select(_ =>
            {
                var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy.invalid/api/verify");
                var content = new StreamContent(new DribbleStream(7, 9, gate));
                content.Headers.ContentLength = null;
                request.Content = content;
                return client.SendAsync(request);
            })
            .ToArray();

        await Task.Delay(200); // let all three measured reads start and dribble
        gate.SetResult(true);

        var responses = await Task.WhenAll(requests.Select(r => r.WaitAsync(TimeSpan.FromSeconds(10))));
        var ok = responses.Count(r => r.StatusCode == HttpStatusCode.OK);
        var tooLarge = responses.Count(r => (int)r.StatusCode == 413);
        // The aggregate bound refuses whichever stream crosses it first, and under a
        // chunk interleave a second stream can cross before the first releases, so the
        // witness is "not all three held": at least one refusal, at least one pass.
        if (ok + tooLarge != 3 || tooLarge < 1 || ok < 1)
        {
            Assert.Fail($"statuses={string.Join(",", responses.Select(r => (int)r.StatusCode))} bodies={string.Join("|", _upstreamBodies)}");
        }

        Assert.All(_upstreamBodies, b => Assert.Equal(63, b.Length));
    }

    [Fact]
    public async Task AggregateBound_ExactlyAtTheCap_CarriesAndReleases()
    {
        // The cap is exact: a body of exactly the cap carries, and a sequential second
        // body of the same size also carries — which only holds if the first request's
        // reservation was released when its response completed.
        var entries = Entries();
        entries["CredProx:MaxAggregateBodyBytes"] = "63";
        using var host = StartProxyHost(entries);
        var client = host.GetTestClient();

        for (var i = 0; i < 2; i++)
        {
            var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            gate.SetResult(true);
            var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy.invalid/api/verify");
            var content = new StreamContent(new DribbleStream(7, 9, gate));
            content.Headers.ContentLength = null;
            request.Content = content;
            var response = await client.SendAsync(request).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        Assert.Equal(2, _upstreamBodies.Count);
        Assert.All(_upstreamBodies, b => Assert.Equal(63, b.Length));
    }

    [Fact]
    public async Task AggregateBoundDisabled_CarriesAWholeBody()
    {
        // A zero aggregate bound disables the bound: the body must carry whole, not
        // answer 413 as an unguarded reservation against a zero max would.
        var entries = Entries();
        entries["CredProx:MaxAggregateBodyBytes"] = "0";
        using var host = StartProxyHost(entries);
        var client = host.GetTestClient();

        var gate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        gate.SetResult(true);
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy.invalid/api/verify");
        var content = new StreamContent(new DribbleStream(7, 9, gate));
        content.Headers.ContentLength = null;
        request.Content = content;

        var response = await client.SendAsync(request).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Single(_upstreamBodies);
        Assert.Equal(63, _upstreamBodies[0].Length);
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
}
/// <summary>
/// The two survivor groups the lead's review of the final mutation evidence at
/// ba50fdf named as real test gaps: held inbound windows are never shown to be
/// released, and the caller key registered for scrubbing is never shown scrubbed
/// from a vendor echo.
/// </summary>
public sealed class M64SurvivorGapTests : IAsyncLifetime
{
    private const string KeyA = "caller-key-alpha";

    private IHost _upstream = null!;
    private readonly List<string> _upstreamEchoes = [];

    public Task InitializeAsync()
    {
        _upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(async context =>
                {
                    // The vendor stub echoes the inbound query and every header it
                    // received, so a forwarded caller key shows up in the body.
                    var echoed = "query:" + (context.Request.QueryString.Value ?? string.Empty)
                        + " headers:" + string.Join(";", context.Request.Headers.Select(h => h.Key + "=" + h.Value.ToString()));
                    _upstreamEchoes.Add(echoed);
                    context.Response.StatusCode = StatusCodes.Status200OK;
                    await context.Response.WriteAsync(echoed);
                }));
            })
            .Start();
        return Task.CompletedTask;
    }

    public async Task DisposeAsync()
    {
        await _upstream.StopAsync();
        _upstream.Dispose();
    }

    private static string Hash(string keyValue) =>
        "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(keyValue))).ToLowerInvariant();

    private static Dictionary<string, string?> Entries(int maxHeld) => new()
    {
        ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
        ["CredProx:Callers:app-a:Keys:0:KeyHash"] = Hash(KeyA),
        ["CredProx:Callers:app-a:QueryParameterName"] = "api_key",
        ["CredProx:Destinations:acme:Template"] = "http://upstream.example/",
        ["CredProx:Callers:app-a:Limits:PermitsPerInterval"] = "100",
        ["CredProx:Callers:app-a:Limits:Interval"] = "00:01:00",
        ["CredProx:Callers:app-a:Limits:MaxHeldInbound"] = maxHeld.ToString(),
    };

    private IHost StartProxyHost(int maxHeld)
    {
        var transport = _upstream.GetTestServer().CreateHandler();
        var route = new RouteConfig
        {
            RouteId = "acme",
            ClusterId = "acme",
            Match = new RouteMatch { Path = "/api/{**catch-all}" },
            Metadata = new Dictionary<string, string> { [CredProxMetadata.Destination] = "acme" },
        };
        var cluster = new ClusterConfig
        {
            ClusterId = "acme",
            Destinations = new Dictionary<string, DestinationConfig>
            {
                ["static"] = new() { Address = "http://static.example/" },
            },
        };

        return new HostBuilder()
            .ConfigureAppConfiguration(build => build.AddInMemoryCollection(Entries(maxHeld)))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxLoginExchange();
                services.AddCredProxCredentials(context.Configuration);
                services.AddCredProxCallerAuthentication(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy().LoadFromMemory([route], [cluster]).AddCredProx(context.Configuration);
                services.AddHttpClient(CredProxHttpClientNames.TokenClient)
                    .ConfigurePrimaryHttpMessageHandler(() => new TokenHandler());
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
            })
            .ConfigureLogging(logging => logging.AddProvider(new CapturingLoggerProvider([])))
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
    }

    private static HttpRequestMessage HeaderRequest()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "http://proxy/api/thing");
        request.Headers.Add("X-CredProx-Key", KeyA);
        return request;
    }

    private async Task<HttpResponseMessage> SendStalledAsync(HttpClient client, TaskCompletionSource<bool> release)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "http://proxy/api/thing");
        request.Headers.Add("X-CredProx-Key", KeyA);
        request.Content = new StalledContent(release);
        return await client.SendAsync(request).WaitAsync(TimeSpan.FromSeconds(30));
    }

    private sealed class StalledContent(TaskCompletionSource<bool> release) : HttpContent
    {
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await release.Task.ConfigureAwait(false);
            await stream.WriteAsync(Encoding.UTF8.GetBytes("stalled-body")).ConfigureAwait(false);
        }

        protected override bool TryComputeLength(out long length)
        {
            length = 12;
            return true;
        }
    }

    private sealed class TokenHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"access_token":"token-1","expires_in":3600,"token_type":"Bearer"}""",
                    Encoding.UTF8, "application/json"),
            });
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

    // More completed requests than the bound, sequentially, across one window:
    // every window must have been released, or the third request would be refused.
    [Fact]
    public async Task SequentialCompletedRequests_AboveTheBound_AllSucceed()
    {
        using var host = StartProxyHost(2);
        var client = host.GetTestClient();
        for (var i = 0; i < 5; i++)
        {
            var response = await client.SendAsync(HeaderRequest()).WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        }

        Assert.Equal(5, _upstreamEchoes.Count);
    }

    // Two held windows refuse the third; completing one held request lets the next
    // through, which only works if the completed request released its window.
    [Fact]
    public async Task HeldRefusal_ThenCompletion_LetsTheNextSucceed()
    {
        using var host = StartProxyHost(2);
        var client = host.GetTestClient();
        var release1 = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release2 = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = SendStalledAsync(client, release1);
        var second = SendStalledAsync(client, release2);
        await Task.Delay(300);

        var refused = await client.SendAsync(HeaderRequest()).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);

        release1.TrySetResult(true);
        var held = await first.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, held.StatusCode);

        var next = await client.SendAsync(HeaderRequest()).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);

        release2.TrySetResult(true);
        var held2 = await second.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, held2.StatusCode);
    }

    // A refused request must not hold a window: after the 429, releasing the one held
    // request still leaves the bound free for the next request.
    [Fact]
    public async Task RefusedRequest_HoldsNoWindow()
    {
        using var host = StartProxyHost(1);
        var client = host.GetTestClient();
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var held = SendStalledAsync(client, release);
        await Task.Delay(300);

        var refused = await client.SendAsync(HeaderRequest()).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.TooManyRequests, refused.StatusCode);

        release.TrySetResult(true);
        var first = await held.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);

        var next = await client.SendAsync(HeaderRequest()).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, next.StatusCode);
    }

    // The header key is forwarded to the vendor, so the echo carries it; the value
    // registered at authentication must be scrubbed from the response body.
    [Fact]
    public async Task HeaderKeyEcho_IsRedacted()
    {
        using var host = StartProxyHost(2);
        var response = await host.GetTestClient().SendAsync(HeaderRequest()).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Single(_upstreamEchoes);
        Assert.DoesNotContain(KeyA, body, StringComparison.Ordinal);
    }

    // The query key is stripped before forwarding, but the echo path must still be
    // scrubbed for both the exact and the case-variant spelling.
    [Theory]
    [InlineData("?api_key=" + KeyA)]
    [InlineData("?API_KEY=" + KeyA)]
    public async Task QueryKeyEcho_IsRedacted(string query)
    {
        using var host = StartProxyHost(2);
        var request = new HttpRequestMessage(HttpMethod.Get, "http://proxy/api/thing" + query);
        var response = await host.GetTestClient().SendAsync(request).WaitAsync(TimeSpan.FromSeconds(10));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Single(_upstreamEchoes);
        Assert.DoesNotContain(KeyA, body, StringComparison.Ordinal);
    }
}
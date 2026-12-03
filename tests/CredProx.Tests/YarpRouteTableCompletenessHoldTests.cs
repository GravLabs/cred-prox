using System.Net;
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
using Microsoft.Extensions.Primitives;
using Xunit;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;

namespace CredProx.Tests;

/// <summary>
/// Unit 3 (lead rulings 19:03Z + 19:04Z): the completeness hold extends to the YARP route
/// table. With the hold up, the gutted reload (failed file + an unrelated provider's tick)
/// currently rebuilds the route table from the file data the failed load cleared, and requests
/// die at endpoint routing before any authentication - the d6 third-lever finding
/// (slice 4b evaluation record, drill d6 third lever). The hold must hold the last complete route
/// table and hand YARP a change token that fires once on recovery.
/// Cell (a) is the empty-table shape the 19:04Z ruling demanded: every route and cluster lives
/// in the broken file, so the gutted reload carries ZERO routes and zero clusters. Cell (a2)
/// is the partial shape: one route survives from another provider. Cell (d) is the
/// detected-and-warned rule: a provider registered after AddCredProx cannot be wrapped, and
/// startup must say so. The startup cell guards the ruling's addendum: the hold can never fail
/// the host's initial load. Cells (c), (e), (f) pin the pass-through: with no breakage, or with
/// no file at all, behavior is what it is today.
/// RED before / GREEN after where they apply; (c), (e), (f) and the startup cell are expected
/// GREEN throughout - they guard against the fix breaking the quiet paths.
/// Cell (g), from the lead's 19:28Z ruling, closes the test-shape gap: it drives the REAL YARP
/// host path - the hosted watcher pulls the provider ONLY when the wrapper's watched token
/// fires, and while the hold is up that token deliberately never fires - and asserts the
/// operator-visible witness lines. Before the announcement moves to hold inception this cell
/// is RED at 980f22a: production never pulls the wrapper mid-hold, so a pull-path announcement
/// is invisible on this path.
/// </summary>
public sealed class YarpRouteTableCompletenessHoldTests : IAsyncLifetime, IDisposable
{
    private const string Truncated = "{\"CredProx\":{\"Credentials\":{\"contoso\"";

    private readonly string _dir = Path.Combine(
        Path.GetTempPath(), "credprox-yarphold-" + Guid.NewGuid().ToString("N"));
    private readonly IHost _upstream;
    private readonly List<IHost> _hosts = [];

    public YarpRouteTableCompletenessHoldTests()
    {
        Directory.CreateDirectory(_dir);
        _upstream = new HostBuilder()
            .ConfigureWebHost(web =>
            {
                web.UseTestServer();
                web.Configure(app => app.Run(context => context.Response.WriteAsync("upstream-ok")));
            })
            .Start();
    }

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        foreach (var host in _hosts)
        {
            await host.StopAsync();
            host.Dispose();
        }
        await _upstream.StopAsync();
        _upstream.Dispose();
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A watcher can still hold the directory; the OS temp dir collects it.
        }
    }

    private string PathFor([System.Runtime.CompilerServices.CallerMemberName] string tag = "cfg") =>
        Path.Combine(_dir, tag + ".json");

    /// <summary>
    /// The whole host in one file: one destination, credential, route and cluster per id.
    /// Cell (a) puts every route and cluster here, so a gutted file means an empty table.
    /// </summary>
    private static string ConfigJson(params string[] ids)
    {
        var dest = string.Join(",", ids.Select(i => $"\"r-{i}\":{{\"Template\":\"http://upstream.example/{i}\"}}"));
        var routes = string.Join(",", ids.Select(i =>
            $"\"r-{i}\":{{\"ClusterId\":\"r-{i}\",\"Match\":{{\"Path\":\"/{i}/{{**catch-all}}\"}},\"Metadata\":{{\"CredProx.Destination\":\"r-{i}\",\"CredProx.Credential\":\"contoso\"}}}}"));
        var clusters = string.Join(",", ids.Select(i =>
            $"\"r-{i}\":{{\"Destinations\":{{\"static\":{{\"Address\":\"http://static.example/\"}}}}}}"));
        return $"{{\"CredProx\":{{\"Destinations\":{{{dest}}},\"Credentials\":{{\"contoso\":{{\"Type\":\"StaticKey\",\"Secret\":\"secret:contoso-key\",\"Name\":\"X-Contoso\"}}}},\"Secrets\":{{\"contoso-key\":\"contoso-key-value\"}}}},\"ReverseProxy\":{{\"Routes\":{{{routes}}},\"Clusters\":{{{clusters}}}}}}}";
    }

    private static void WriteAtomically(string path, string content)
    {
        var temp = path + ".pending";
        File.WriteAllText(temp, content);
        File.Move(temp, path, overwrite: true);
    }

    private sealed record ProxyHost(
        IHost Host,
        IConfigurationRoot Config,
        ReloadableMemoryConfigurationProvider Probe,
        CountingListener Listener,
        CapturingLoggerFactory Logs);

    private ProxyHost StartFileHost(
        string jsonPath,
        Dictionary<string, string?>? probeExtra = null,
        bool lateProvider = false,
        bool ignoreBrokenStart = false)
    {
        var probeData = new Dictionary<string, string?> { ["Probe:Tick"] = "0" };
        if (probeExtra is not null)
        {
            foreach (var (key, value) in probeExtra)
            {
                probeData[key] = value;
            }
        }

        var transport = _upstream.GetTestServer().CreateHandler();
        var logs = new CapturingLoggerFactory();
        var listener = new CountingListener();

        var host = new HostBuilder()
            .ConfigureAppConfiguration(build =>
            {
                build.AddJsonFile(jsonPath, optional: false, reloadOnChange: true);
                if (ignoreBrokenStart)
                {
                    // The host decides to survive a broken file: the chained CredProx observer
                    // logs and keeps its hold, the host's own handler sets Ignore.
                    foreach (var source in build.Sources.OfType<FileConfigurationSource>())
                    {
                        source.OnLoadException = context => context.Ignore = true;
                    }
                }
                build.Add(new ReloadableMemoryConfigurationSource(probeData));
            })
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
                if (lateProvider)
                {
                    // The cell (d) shape: registered AFTER AddCredProx, so it cannot be wrapped.
                    services.AddSingleton<IProxyConfigProvider, EmptyLateProvider>();
                }
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
                services.AddSingleton<IConfigChangeListener>(listener);
                services.AddSingleton<ILoggerFactory>(logs);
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
        _hosts.Add(host);

        var config = (IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>();
        return new ProxyHost(
            host,
            config,
            config.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single(),
            listener,
            logs);
    }

    private static async Task<int> GetAsync(IHost host, string path)
    {
        using var response = await host.GetTestServer().CreateClient().GetAsync(path);
        return (int)response.StatusCode;
    }

    private static async Task WaitUntil(Func<Task<bool>> condition, string because, int seconds = 20)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(seconds);
        while (DateTime.UtcNow < deadline)
        {
            if (await condition())
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for: {because}");
    }

    private static async Task GutAndWait(ProxyHost p)
    {
        await WaitUntil(() => Task.FromResult(p.Config["CredProx:Secrets:contoso-key"] is null),
            "the failed reload to clear the file's data");
    }

    private static int HoldWarnings(CapturingLoggerFactory logs) =>
        logs.Entries.Count(e => e.Level == LogLevel.Warning
            && e.Message.Contains("Configuration is incomplete", StringComparison.Ordinal));

    private static int RouteHoldLines(CapturingLoggerFactory logs) =>
        logs.Entries.Count(e => e.Level == LogLevel.Information
            && e.Message.Contains("holds the YARP route table", StringComparison.Ordinal));

    private static int RouteReleaseLines(CapturingLoggerFactory logs) =>
        logs.Entries.Count(e => e.Level == LogLevel.Information
            && e.Message.Contains("released the YARP route table", StringComparison.Ordinal));

    // ---- cell (a): the empty-table shape the 19:04Z ruling demanded -------------------

    [Fact]
    public async Task GuttedReload_AllRoutesInBrokenFile_RoutesKeepServing()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme", "beta"));
        var p = StartFileHost(path);
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));
        Assert.Equal(200, await GetAsync(p.Host, "/beta"));
        Assert.Equal(1, p.Listener.Applied); // the startup configuration

        WriteAtomically(path, Truncated);
        await GutAndWait(p);
        p.Probe.Reload(); // the unrelated tick (d6 lever 3): fires the root token
        await Task.Delay(TimeSpan.FromSeconds(1)); // YARP's reload loop, if unheld, acts in ms

        Assert.Equal(200, await GetAsync(p.Host, "/acme")); // hold: routes survive
        Assert.Equal(200, await GetAsync(p.Host, "/beta"));
        Assert.Equal(1, p.Listener.Applied); // no gutted configuration was ever applied
        Assert.True(HoldWarnings(p.Logs) >= 1, "the hold announced itself");
    }

    // ---- cell (a2): the partial shape --------------------------------------------------

    [Fact]
    public async Task GuttedReload_PartialShape_RoutesFromBothSourcesKeepServing()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var p = StartFileHost(path, probeExtra: new Dictionary<string, string?>
        {
            ["CredProx:Destinations:r-gamma:Template"] = "http://upstream.example/gamma",
            ["ReverseProxy:Routes:r-gamma:ClusterId"] = "r-gamma",
            ["ReverseProxy:Routes:r-gamma:Match:Path"] = "/gamma/{**catch-all}",
            ["ReverseProxy:Routes:r-gamma:Metadata:CredProx.Destination"] = "r-gamma",
            ["ReverseProxy:Routes:r-gamma:Metadata:CredProx.Credential"] = "contoso",
            ["ReverseProxy:Clusters:r-gamma:Destinations:static:Address"] = "http://static.example/",
        });
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));
        Assert.Equal(200, await GetAsync(p.Host, "/gamma"));

        WriteAtomically(path, Truncated);
        await GutAndWait(p);
        p.Probe.Reload();
        await Task.Delay(TimeSpan.FromSeconds(1));

        // The gutted reload now carries a VALID survivor (gamma): per-item validation passes
        // for it, so only a held provider keeps the file's route alive.
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));
        Assert.Equal(200, await GetAsync(p.Host, "/gamma"));
    }

    // ---- cell (b): recovery fires one reload, and the fix's edits apply ----------------

    [Fact]
    public async Task Recovery_FiresExactlyOneReload_AndFixEditsApply()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme", "beta"));
        var p = StartFileHost(path);
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));

        WriteAtomically(path, Truncated);
        await GutAndWait(p);
        p.Probe.Reload();
        // The hold announcement is the event the old fixed one-second settle raced:
        // measured under load it lands well past a second after the write, so the
        // cell waits for the announcement itself with a generous ceiling.
        await WaitUntil(() => Task.FromResult(RouteHoldLines(p.Logs) >= 1),
            "the hold announcement for the truncated table", seconds: 30);
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));
        Assert.Equal(1, p.Listener.Applied);

        WriteAtomically(path, ConfigJson("acme", "beta", "extra")); // the operator's fix
        await WaitUntil(async () => await GetAsync(p.Host, "/extra") == 200,
            "the fixed file to serve its new route");
        await Task.Delay(TimeSpan.FromSeconds(1)); // settle: no second application behind it

        Assert.Equal(2, p.Listener.Applied); // exactly one reload, on recovery
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));
        Assert.Equal(200, await GetAsync(p.Host, "/beta"));
    }

    // ---- cell (c): a good edit with no breakage applies as today -----------------------

    [Fact]
    public async Task GoodRouteEdit_NoBreakage_AppliesAsToday()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var p = StartFileHost(path);
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));

        WriteAtomically(path, ConfigJson("acme", "extra"));
        await WaitUntil(async () => await GetAsync(p.Host, "/extra") == 200,
            "the good save to serve its new route");
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));
        Assert.Equal(0, HoldWarnings(p.Logs));
    }

    // ---- cell (d): a provider registered after AddCredProx is detected and warned ------

    [Fact]
    public async Task LateProvider_RegisteredAfterAddCredProx_WarnedUnprotected()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var p = StartFileHost(path, lateProvider: true);
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));

        await WaitUntil(() => Task.FromResult(p.Logs.Entries.Any(e =>
            e.Level == LogLevel.Warning
            && e.Message.Contains("EmptyLateProvider", StringComparison.Ordinal)
            && e.Message.Contains("not wrapped", StringComparison.Ordinal))),
            "the startup Warning naming the late provider unprotected", seconds: 5);
    }

    // ---- cell (e): no breakage, the wrapped providers pass everything through ------------

    [Fact]
    public async Task NoBreakage_BehaviorUnchanged_NoHoldNoWarnings()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var p = StartFileHost(path);
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));

        p.Probe.Set("Probe:Tick", "1");
        p.Probe.Reload();
        p.Probe.Reload();
        await Task.Delay(TimeSpan.FromSeconds(1));

        Assert.Equal(200, await GetAsync(p.Host, "/acme")); // served exactly as today
        Assert.Equal(0, HoldWarnings(p.Logs));
        Assert.DoesNotContain(p.Logs.Entries, e =>
            e.Level == LogLevel.Warning && e.Message.Contains("not wrapped", StringComparison.Ordinal));
    }

    // ---- cell (f): a host with no config file at all behaves as today --------------------

    [Fact]
    public async Task InMemoryOnlyHost_NoHoldNoWarnings_ReloadStillAddsRoute()
    {
        var transport = _upstream.GetTestServer().CreateHandler();
        var logs = new CapturingLoggerFactory();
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
                    sp => new StubTransportFactory(sp, transport));
                services.AddSingleton<ILoggerFactory>(logs);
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
        _hosts.Add(host);

        var config = (IConfigurationRoot)host.Services.GetRequiredService<IConfiguration>();
        var reloadable = config.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single();

        Assert.Equal(200, await GetAsync(host, "/acme"));

        reloadable.Set("ReverseProxy:Routes:late:ClusterId", "late");
        reloadable.Set("ReverseProxy:Routes:late:Match:Path", "/late/{**catch-all}");
        reloadable.Set("CredProx:Destinations:late:Template", "http://upstream.example/late");
        reloadable.Set("ReverseProxy:Routes:late:Metadata:CredProx.Destination", "late");
        reloadable.Set("ReverseProxy:Routes:late:Metadata:CredProx.Credential", "contoso");
        reloadable.Set("ReverseProxy:Clusters:late:Destinations:static:Address", "http://static.example/");
        reloadable.Reload();
        await WaitUntil(async () => await GetAsync(host, "/late") == 200,
            "the in-memory-added route to serve");

        Assert.Equal(0, HoldWarnings(logs));
        Assert.DoesNotContain(logs.Entries, e =>
            e.Level == LogLevel.Warning && e.Message.Contains("not wrapped", StringComparison.Ordinal));
    }

    // ---- startup guard: the hold must never fail the initial load ------------------------

    [Fact]
    public async Task BrokenFileAtStartup_HostStillStarts_AndRecoversWhenHealed()
    {
        var path = PathFor();
        WriteAtomically(path, Truncated); // broken before the host ever builds
        var p = StartFileHost(path, ignoreBrokenStart: true);

        // The host came up (reaching here proves it): no snapshot existed at the initial load,
        // so the hold passed the configuration through as it was - empty routes, plain 404.
        Assert.Equal(404, await GetAsync(p.Host, "/acme"));

        WriteAtomically(path, ConfigJson("acme", "beta"));
        await WaitUntil(async () => await GetAsync(p.Host, "/acme") == 200,
            "the healed file to serve");
        Assert.Equal(200, await GetAsync(p.Host, "/beta"));
    }

    // ---- cell (g): the witness through the REAL host path (lead ruling 19:28Z) ------------

    [Fact]
    public async Task RealHostPath_HoldAndRelease_RouteTableLinesAnnounceOnceEach()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme", "beta"));
        var p = StartFileHost(path);
        Assert.Equal(200, await GetAsync(p.Host, "/acme"));

        // Nothing announces on the quiet startup path.
        Assert.Equal(0, RouteHoldLines(p.Logs));
        Assert.Equal(0, RouteReleaseLines(p.Logs));

        WriteAtomically(path, Truncated);
        await GutAndWait(p);
        p.Probe.Reload(); // the d6 lever-3 tick. This cell never calls GetConfig(): the only
                          // puller on this path is YARP's hosted watcher, and while the hold is
                          // up its watched token never fires - the exact production shape the
                          // d6 re-run proved invisible for the pull-path announcement.
        await Task.Delay(TimeSpan.FromSeconds(1));

        Assert.Equal(1, RouteHoldLines(p.Logs)); // exactly one inception announcement
        Assert.Equal(0, RouteReleaseLines(p.Logs)); // nothing to release while still broken
        Assert.Contains(p.Logs.Entries, e => e.Level == LogLevel.Information
            && e.Message.Contains("2 routes", StringComparison.Ordinal)); // names the held count
        Assert.Equal(200, await GetAsync(p.Host, "/acme")); // held table still serves

        WriteAtomically(path, ConfigJson("acme", "beta", "extra"));
        await WaitUntil(async () => await GetAsync(p.Host, "/extra") == 200,
            "the healed file to serve its new route");
        await Task.Delay(TimeSpan.FromSeconds(1)); // let the release settle

        Assert.Equal(1, RouteReleaseLines(p.Logs)); // exactly one release line
        Assert.Equal(1, RouteHoldLines(p.Logs));    // not re-announced
    }

    // ---- cell (h) (F-4, fold): a keyed provider is never silently deleted ---------------

    /// <summary>
    /// F-4 (real bug, fold ruling "never remove a descriptor you cannot re-add exactly"):
    /// the wrapping pass removed every IProxyConfigProvider descriptor and re-added only the
    /// three unkeyed shapes, but a keyed descriptor reports ImplementationType,
    /// ImplementationInstance and ImplementationFactory ALL null and would lose its key on a
    /// re-add - so it was deleted outright. RED before: the descriptor is gone and the keyed
    /// service does not resolve. GREEN after: the descriptor is still in the collection the
    /// host was built from (ServiceKey preserved), the host's own instance resolves by key,
    /// and the startup Warning names it - exactly once, the no-double-warn bar.
    /// </summary>
    [Fact]
    public async Task KeyedProvider_RegisteredBeforeAddCredProx_SurvivesUnwrappedAndIsNamed()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var transport = _upstream.GetTestServer().CreateHandler();
        var logs = new CapturingLoggerFactory();
        var keyed = new EmptyLateProvider();
        IServiceCollection? registered = null;

        var host = new HostBuilder()
            .ConfigureAppConfiguration(build =>
                build.AddJsonFile(path, optional: false, reloadOnChange: true))
            .ConfigureServices((context, services) =>
            {
                registered = services;
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                // The F-4 shape: a keyed provider registered BEFORE AddCredProx - the
                // wrapping pass used to remove it regardless of order.
                services.AddKeyedSingleton<IProxyConfigProvider>("fold", keyed);
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
                services.AddSingleton<ILoggerFactory>(logs);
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
        _hosts.Add(host);

        // The descriptor the host was actually built from still carries the keyed registration.
        Assert.NotNull(registered);
        Assert.Contains(registered, d => d.ServiceType == typeof(IProxyConfigProvider)
            && Equals(d.ServiceKey, "fold"));
        // Resolvable by key - and it is the host's own instance, not a replacement.
        Assert.Same(keyed, host.Services.GetRequiredKeyedService<IProxyConfigProvider>("fold"));

        // Named as unprotected, exactly once (keyed invisible to the unkeyed enumerable must
        // not mean invisible at all; the merged Warning must not fire twice).
        var warnings = logs.Entries
            .Where(e => e.Level == LogLevel.Warning
                && e.Message.Contains("not wrapped", StringComparison.Ordinal))
            .ToList();
        Assert.Single(warnings);
        Assert.Contains("fold", warnings[0].Message, StringComparison.Ordinal);
        Assert.Contains(nameof(EmptyLateProvider), warnings[0].Message, StringComparison.Ordinal);

        Assert.Equal(200, await GetAsync(host, "/acme")); // the protected path is unaffected
    }

    // ---- cell (i) (F-4, fold): two registrations of one type stay two instances ----------

    /// <summary>
    /// F-4 second shape: two AddSingleton registrations of ONE implementation type collapsed
    /// because both holders resolved it with GetRequiredService(type), which hands back only
    /// the LAST instance (measured: both holders resolve the same instance). RED before: the two
    /// wrappers present the same inner's route set. GREEN after: each holder takes its own
    /// slot of the implementation-type enumerable, so both instances and both route sets
    /// survive, and neither is warned about (they ARE wrapped). Enumerating the service
    /// after AddCredProx yields THREE wrappers - YARP's own file provider plus one per
    /// twin registration - so the cell counts wrappers that way and asserts on the two
    /// distinct twin-* route ids, which is what the collapse actually destroyed.
    /// </summary>
    [Fact]
    public async Task SameTypeTwice_RegisteredBeforeAddCredProx_BothInstancesSurvive()
    {
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var transport = _upstream.GetTestServer().CreateHandler();
        var logs = new CapturingLoggerFactory();

        var host = new HostBuilder()
            .ConfigureAppConfiguration(build =>
                build.AddJsonFile(path, optional: false, reloadOnChange: true))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddSingleton<IProxyConfigProvider, TwinProvider>();
                services.AddSingleton<IProxyConfigProvider, TwinProvider>();
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
                services.AddSingleton<ILoggerFactory>(logs);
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
        _hosts.Add(host);

        Assert.Equal(200, await GetAsync(host, "/acme"));

        var held = host.Services.GetServices<IProxyConfigProvider>().ToList();
        Assert.Equal(3, held.Count); // YARP's file provider + one wrapper per twin registration
        var routeIds = held
            .SelectMany(p => p.GetConfig().Routes)
            .Select(r => r.RouteId)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        // RED today: the collapse left both wrappers presenting ONE twin's routes.
        Assert.Equal(2, routeIds.Count(id => id.StartsWith("twin-", StringComparison.Ordinal)));
        Assert.Equal(0, logs.Entries.Count(e => e.Level == LogLevel.Warning
            && e.Message.Contains("not wrapped", StringComparison.Ordinal))); // wrapped, so not named
    }

    // ---- cells (j)(k)(l): release ordering vs the inner rebuild (fold ruling 23:46Z) ----
    //
    // The wrapper's release used to race the inner provider's rebuild: when the root-token
    // callback won the reload dispatch it fired YARP while the inner still handed out the
    // gutted snapshot (measured: 17 routing-layer 404s in 16 of 30 release episodes). These
    // cells force BOTH orders deterministically. The fake inner provider watches the root the
    // way YARP's own provider does - every root reload rebuilds its content into a fresh
    // IProxyConfig object with a fresh token - and Arm() registers that subscription, so
    // arming before vs after the wrapper's construction chooses who runs first in the reload
    // dispatch (CancellationTokenSource fires callbacks in registration order). The captured
    // pulls stand in for YARP's reload loop: a pull taken inside the change-token callback
    // sees exactly the content YARP would route from. Cell (j) is the order that lost the
    // race - RED before the fix; cells (k) and (l) cover the safe order and the release-
    // exactly-once shape and are expected GREEN at the baseline too (disclosed, asserted).

    [Fact]
    public async Task RootDispatchedBeforeInnerRebuild_RecoveryNeverServesGuttedSnapshot()
    {
        var path = PathFor("ordering-root-first");
        WriteAtomically(path, ConfigJson("acme"));
        var (root, logs, tick) = StartUnitRoot(path);
        var completeness = new ConfigurationCompleteness(root, logs.CreateLogger("CredProx"));
        var inner = new RootWatchedFakeProvider(root, r => r["CredProx:Secrets:contoso-key"] is not null);
        var sut = new CompletenessHeldProxyConfigProvider(
            inner, completeness, root, logs.CreateLogger("CredProx"));
        var served = new System.Collections.Concurrent.ConcurrentQueue<int>();
        var pull = sut.GetConfig();
        Assert.Equal(2, pull.Routes.Count);
        pull.ChangeToken.RegisterChangeCallback(
            _ => served.Enqueue(sut.GetConfig().Routes.Count), null);

        inner.Arm(); // AFTER the wrapper: on root dispatch, the wrapper's root callback runs first
        WriteAtomically(path, Truncated);
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is null),
            "the failed reload to clear the file data");
        tick.Reload(); // the d6 tick fires the root token and drives the gutted rebuild
        await WaitUntil(
            () => Task.FromResult(inner.CurrentRouteCount == 0 && RouteHoldLines(logs) == 1),
            "the tick-driven rebuild to come back empty and announce the hold");
        Assert.Equal(2, sut.GetConfig().Routes.Count); // the held snapshot serves through the episode

        WriteAtomically(path, ConfigJson("acme"));
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is not null),
            "the file to load cleanly again");
        tick.Reload(); // one more dispatch; no-op if the clean reload already released
        await WaitUntil(
            () => Task.FromResult(RouteReleaseLines(logs) == 1 && inner.CurrentRouteCount == 2),
            "recovery, the inner rebuild and the single release line");
        Assert.Equal(2, sut.GetConfig().Routes.Count);
        Assert.False(served.IsEmpty); // the release really dispatched a YARP-style pull
        Assert.All(served, count => Assert.True(
            count >= 2, $"a pull at the release fire saw {count} routes - the gutted snapshot reached YARP"));
        Assert.Equal(1, RouteHoldLines(logs));
        Assert.Equal(1, RouteReleaseLines(logs));
    }

    [Fact]
    public async Task RootDispatchedAfterInnerRebuild_ReleaseServesTheCompleteTable()
    {
        var path = PathFor("ordering-inner-first");
        WriteAtomically(path, ConfigJson("acme"));
        var (root, logs, tick) = StartUnitRoot(path);
        var completeness = new ConfigurationCompleteness(root, logs.CreateLogger("CredProx"));
        var inner = new RootWatchedFakeProvider(root, r => r["CredProx:Secrets:contoso-key"] is not null);
        inner.Arm(); // BEFORE the wrapper: the inner rebuild dispatches first - the safe 50%
        var sut = new CompletenessHeldProxyConfigProvider(
            inner, completeness, root, logs.CreateLogger("CredProx"));
        var served = new System.Collections.Concurrent.ConcurrentQueue<int>();
        var pull = sut.GetConfig();
        Assert.Equal(2, pull.Routes.Count);
        pull.ChangeToken.RegisterChangeCallback(
            _ => served.Enqueue(sut.GetConfig().Routes.Count), null);

        WriteAtomically(path, Truncated);
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is null),
            "the failed reload to clear the file data");
        tick.Reload(); // the d6 tick fires the root token and drives the gutted rebuild
        await WaitUntil(
            () => Task.FromResult(inner.CurrentRouteCount == 0 && RouteHoldLines(logs) == 1),
            "the tick-driven rebuild to come back empty and announce the hold");
        Assert.Equal(2, sut.GetConfig().Routes.Count);

        WriteAtomically(path, ConfigJson("acme"));
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is not null),
            "the file to load cleanly again");
        tick.Reload(); // one more dispatch; no-op if the clean reload already released
        await WaitUntil(
            () => Task.FromResult(RouteReleaseLines(logs) == 1 && inner.CurrentRouteCount == 2),
            "recovery, the inner rebuild and the single release line");
        Assert.Equal(2, sut.GetConfig().Routes.Count);
        Assert.False(served.IsEmpty);
        Assert.All(served, count => Assert.True(
            count >= 2, $"a pull at the release fire saw {count} routes"));
        Assert.Equal(1, RouteHoldLines(logs));
        Assert.Equal(1, RouteReleaseLines(logs));
    }

    [Fact]
    public async Task BrokenFileWithoutProxySection_StillReleasesExactlyOnce()
    {
        // The file that breaks carries no ReverseProxy section: the table is never gutted,
        // but both change callbacks still dispatch at recovery, which is the shape where a
        // second release fire could sneak a double token-cancel and a double operator line.
        var proxyPath = PathFor("proxy-healthy");
        var brokenPath = PathFor("broken-no-proxy");
        const string BrokenOk = "{\"CredProx\":{\"Secrets\":{\"other-key\":\"v\"}}}";
        WriteAtomically(proxyPath, ConfigJson("acme", "beta"));
        WriteAtomically(brokenPath, BrokenOk);
        var (root, logs, tick) = StartUnitRoot(proxyPath, brokenPath);
        var completeness = new ConfigurationCompleteness(root, logs.CreateLogger("CredProx"));
        var inner = new RootWatchedFakeProvider(
            root, r => r.GetSection("ReverseProxy:Routes").GetChildren().Any());
        var sut = new CompletenessHeldProxyConfigProvider(
            inner, completeness, root, logs.CreateLogger("CredProx"));
        var served = new System.Collections.Concurrent.ConcurrentQueue<int>();
        var pull = sut.GetConfig();
        Assert.Equal(2, pull.Routes.Count);
        pull.ChangeToken.RegisterChangeCallback(
            _ => served.Enqueue(sut.GetConfig().Routes.Count), null);

        inner.Arm();
        WriteAtomically(brokenPath, Truncated);
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:other-key"] is null),
            "the broken route-less file to fail its provider");
        tick.Reload(); // the d6 tick: the only root fire the gutted window gets
        await WaitUntil(
            () => Task.FromResult(RouteHoldLines(logs) == 1),
            "the tick-driven rebuild to announce the hold");
        Assert.Equal(2, inner.CurrentRouteCount); // the proxy file is healthy; the table was never gutted
        Assert.Equal(2, sut.GetConfig().Routes.Count);

        WriteAtomically(brokenPath, "{\"CredProx\":{\"Secrets\":{\"other-key\":\"v2\"}}}");
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:other-key"] is not null),
            "the file to load cleanly again");
        tick.Reload(); // one more dispatch; no-op if the clean reload already released
        await WaitUntil(() => Task.FromResult(RouteReleaseLines(logs) == 1), "the single release line");
        await Task.Delay(300); // the window a double fire would land in: both callbacks dispatch at recovery
        Assert.Equal(1, RouteHoldLines(logs));
        Assert.Equal(1, RouteReleaseLines(logs));
        Assert.Equal(2, sut.GetConfig().Routes.Count);
        Assert.All(served, count => Assert.True(
            count >= 2, $"a pull at the release fire saw {count} routes"));
    }

    // ---- cells (m)(n)(o)(p) (fold stryker): the four observable gaps the mutants proved ---
    //
    // Scoped mutation testing at the fold SHA left exactly four functional survivors. Cells
    // (m)(n) close the two hold-path record/guard gaps: both are only observable in the
    // post-clear window - the moment the clean reload has restored completeness but the
    // inner provider has not yet rebuilt. The window is made deterministic by registering
    // the pulling root callback BEFORE inner.Arm(): on the clean reload the callback runs
    // between the completeness recovery and the inner rebuild, so a served gutted snapshot
    // or a stale table is caught exactly where YARP would have caught it (the measured
    // release-404 defect). Cell (m) deliberately never pulls DURING the hold - a held pull
    // records the gutted identity through GetConfig, which is how the record mutant
    // survived cell (j). Cells (o)(p) close the wrap-pass gaps: an instance-registered
    // provider must be wrapped (not "unrecognized shape"), and each skipped keyed
    // registration must name its own implementation type in the startup Warning - the
    // F-4 naming contract for both the typed chain and the factory chain.

    [Fact]
    public async Task HeldEpisodeWithoutPullDuringHold_PostClearWindowServesHeldTable()
    {
        // (m): no GetConfig call happens while the hold is up, so the ONLY record of the
        // gutted object's identity is the one the hold branch takes at dispatch. A record
        // removed there lets the post-clear window pull serve the gutted snapshot - zero
        // routes to a YARP that pulls exactly then. The correct answer in the window is
        // the held lastComplete, never the current gutted object.
        var path = PathFor("nopull-window");
        WriteAtomically(path, ConfigJson("acme"));
        var (root, logs, tick) = StartUnitRoot(path);
        var completeness = new ConfigurationCompleteness(root, logs.CreateLogger("CredProx"));
        var inner = new RootWatchedFakeProvider(root, r => r["CredProx:Secrets:contoso-key"] is not null);
        var sut = new CompletenessHeldProxyConfigProvider(
            inner, completeness, root, logs.CreateLogger("CredProx"));
        var window = new System.Collections.Concurrent.ConcurrentQueue<int>();
        _ = ChangeToken.OnChange(root.GetReloadToken, () =>
        {
            // Only ever pull after the clean reload: a pull during the hold would record
            // the gutted object itself and hide the very gap this cell exists to close.
            if (root["CredProx:Secrets:contoso-key"] is not null)
            {
                window.Enqueue(sut.GetConfig().Routes.Count);
            }
        });
        var served = new System.Collections.Concurrent.ConcurrentQueue<int>();
        var pull = sut.GetConfig();
        Assert.Equal(2, pull.Routes.Count);
        pull.ChangeToken.RegisterChangeCallback(
            _ => served.Enqueue(sut.GetConfig().Routes.Count), null);

        inner.Arm(); // AFTER this callback: on the clean reload it runs before the inner rebuild
        WriteAtomically(path, Truncated);
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is null),
            "the failed reload to clear the file data");
        tick.Reload(); // the d6 tick drives the gutted rebuild and the hold
        await WaitUntil(
            () => Task.FromResult(inner.CurrentRouteCount == 0 && RouteHoldLines(logs) == 1),
            "the tick-driven rebuild to come back empty and announce the hold");
        // deliberately NO pull here - that is the difference from cell (j)

        WriteAtomically(path, ConfigJson("acme"));
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is not null),
            "the file to load cleanly again");
        tick.Reload(); // one more dispatch; no-op if the clean reload already released
        await WaitUntil(
            () => Task.FromResult(RouteReleaseLines(logs) == 1 && inner.CurrentRouteCount == 2),
            "recovery, the inner rebuild and the single release line");
        Assert.False(window.IsEmpty); // the window pull really ran at the clean dispatch
        Assert.All(window, count => Assert.True(
            count == 2, $"the post-clear window pull saw {count} routes - the gutted snapshot was served, or the hold never held"));
        Assert.Equal(2, sut.GetConfig().Routes.Count);
        Assert.All(served, count => Assert.True(
            count >= 2, $"a pull at the release fire saw {count} routes"));
        Assert.Equal(1, RouteHoldLines(logs));
        Assert.Equal(1, RouteReleaseLines(logs));
    }

    [Fact]
    public async Task PostClearWindowServesHeldTable_ReleaseServesTheRebuiltTable()
    {
        // (n): the fast-path guard on GetConfig is the pair "not holding AND this object was
        // never seen while held". Loosening either half is only observable in the same
        // deterministic window: the gutted object is still current but the hold has cleared.
        // The correct answer there is the held lastComplete (2); a loosened guard serves the
        // gutted object (0) or, at release, a stale table instead of the rebuilt one - so
        // the recovery table carries a THIRD route and the release pull must be 3.
        var path = PathFor("window-third");
        WriteAtomically(path, ConfigJson("acme", "beta"));
        var (root, logs, tick) = StartUnitRoot(path);
        var completeness = new ConfigurationCompleteness(root, logs.CreateLogger("CredProx"));
        var inner = new RootWatchedFakeProvider(
            root,
            r => r["CredProx:Secrets:contoso-key"] is not null,
            r => r.GetSection("ReverseProxy:Routes").GetChildren().Count());
        var sut = new CompletenessHeldProxyConfigProvider(
            inner, completeness, root, logs.CreateLogger("CredProx"));
        var window = new System.Collections.Concurrent.ConcurrentQueue<int>();
        _ = ChangeToken.OnChange(root.GetReloadToken, () =>
        {
            if (root["CredProx:Secrets:contoso-key"] is not null)
            {
                window.Enqueue(sut.GetConfig().Routes.Count);
            }
        });
        var served = new System.Collections.Concurrent.ConcurrentQueue<int>();
        var pull = sut.GetConfig();
        Assert.Equal(2, pull.Routes.Count); // two routes while the file has two
        pull.ChangeToken.RegisterChangeCallback(
            _ => served.Enqueue(sut.GetConfig().Routes.Count), null);

        inner.Arm();
        WriteAtomically(path, Truncated);
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is null),
            "the failed reload to clear the file data");
        tick.Reload();
        await WaitUntil(
            () => Task.FromResult(inner.CurrentRouteCount == 0 && RouteHoldLines(logs) == 1),
            "the tick-driven rebuild to come back empty and announce the hold");
        Assert.Equal(2, sut.GetConfig().Routes.Count); // the held snapshot serves through the episode

        WriteAtomically(path, ConfigJson("acme", "beta", "gamma"));
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is not null),
            "the file to load cleanly again with a third route");
        tick.Reload(); // one more dispatch; no-op if the clean reload already released
        await WaitUntil(
            () => Task.FromResult(RouteReleaseLines(logs) == 1 && inner.CurrentRouteCount == 3),
            "recovery, the rebuilt three-route table and the single release line");
        Assert.False(window.IsEmpty);
        // The FIRST post-clear pull is the window itself - completeness restored, inner not
        // yet rebuilt: the held lastComplete (2), never the gutted object (0). Later clean
        // dispatches legitimately serve the rebuilt table, so they are bound only by
        // "never gutted".
        Assert.True(window.First() == 2,
            $"the post-clear window pull saw {window.First()} routes - must be the held lastComplete (2), never the gutted object (0)");
        Assert.All(window, count => Assert.True(
            count >= 2, $"a post-clear pull saw {count} routes - the gutted snapshot was served"));
        Assert.Equal(3, sut.GetConfig().Routes.Count); // after release the rebuilt table serves
        Assert.All(served, count => Assert.True(
            count >= 2, $"a pull at the release fire saw {count} routes"));
        Assert.Equal(1, RouteHoldLines(logs));
        Assert.Equal(1, RouteReleaseLines(logs));
    }

    [Fact]
    public async Task InstanceRegisteredProvider_RegisteredBeforeAddCredProx_IsWrapped()
    {
        // (o): the wrap pass pre-classifies descriptors; an instance registration is a
        // re-addable shape and its provider MUST end up behind the hold. Classified as
        // "unrecognized shape" instead, the raw provider serves gutted tables unprotected -
        // and the startup Warning then names it, which wrapped providers never are.
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var transport = _upstream.GetTestServer().CreateHandler();
        var logs = new CapturingLoggerFactory();
        var late = new EmptyLateProvider();

        var host = new HostBuilder()
            .ConfigureAppConfiguration(build =>
                build.AddJsonFile(path, optional: false, reloadOnChange: true))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                // The instance shape: ImplementationInstance set, type and factory null.
                services.AddSingleton<IProxyConfigProvider>(late);
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
                services.AddSingleton<ILoggerFactory>(logs);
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
        _hosts.Add(host);

        var held = host.Services.GetServices<IProxyConfigProvider>().ToList();
        Assert.Equal(2, held.Count); // YARP's file provider + this instance registration
        Assert.All(held, p => Assert.IsType<CompletenessHeldProxyConfigProvider>(p));
        Assert.Equal(0, logs.Entries.Count(e => e.Level == LogLevel.Warning
            && e.Message.Contains("not wrapped", StringComparison.Ordinal))); // wrapped, so not named
        Assert.Equal(200, await GetAsync(host, "/acme"));
    }

    [Fact]
    public async Task KeyedTypeAndFactoryRegistrations_WarningNamesEachByTypeAndKey()
    {
        // (p): F-4 naming contract on the keyed branch. A keyed registration is left in
        // place and must be named in the merged startup Warning by the type behind it. The
        // type is resolved through the KeyedImplementationType -> Instance -> Factory-
        // return-type chain; dropping either outer link silently degrades the operator-
        // visible name to "a keyed factory registration". Both remaining shapes - a typed
        // and a factory keyed registration - are registered here so each chain link is
        // pinned by name, per key, in the one merged Warning.
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var transport = _upstream.GetTestServer().CreateHandler();
        var logs = new CapturingLoggerFactory();

        var host = new HostBuilder()
            .ConfigureAppConfiguration(build =>
                build.AddJsonFile(path, optional: false, reloadOnChange: true))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.Add(ServiceDescriptor.DescribeKeyed(
                    typeof(IProxyConfigProvider), "typed", typeof(TwinProvider),
                    ServiceLifetime.Singleton));
                // The chain names a keyed factory by the delegate's DECLARED return type,
                // so the descriptor must carry a TwinProvider-typed factory for the naming
                // contract to have something specific to name.
                services.Add(ServiceDescriptor.DescribeKeyed(
                    typeof(IProxyConfigProvider), "factory",
                    (Func<IServiceProvider, object, TwinProvider>)((sp, key) => new TwinProvider()),
                    ServiceLifetime.Singleton));
                services.AddReverseProxy()
                    .LoadFromConfig(context.Configuration.GetSection("ReverseProxy"))
                    .AddCredProx(context.Configuration);
                services.AddSingleton<IForwarderHttpClientFactory>(
                    sp => new StubTransportFactory(sp, transport));
                services.AddSingleton<ILoggerFactory>(logs);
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
        _hosts.Add(host);

        var warnings = logs.Entries
            .Where(e => e.Level == LogLevel.Warning
                && e.Message.Contains("not wrapped", StringComparison.Ordinal))
            .ToList();
        Assert.Single(warnings); // merged, never per-provider
        var message = warnings[0].Message;
        // F-5 (4c) full-message pin (mutant 1969, fold survivor): dropping the keyed
        // branch's `continue` makes each keyed descriptor ALSO fall into the
        // unrecognized-shape branch and add a false "a registration of an unrecognized
        // descriptor shape" name to this merged line. The previous Contains chain stayed
        // green under the mutant; the exact full line does not.
        var twinFull = typeof(TwinProvider).FullName;
        Assert.Equal(
            "CredProx completeness hold: proxy configuration provider(s) "
            + $"{twinFull} (key \"typed\"), {twinFull} (key \"factory\") "
            + "are not wrapped by the completeness hold (registered after AddCredProx, keyed, "
            + "or outside its chain); their route tables are not protected when a configuration "
            + "file fails to load.",
            message);
        Assert.DoesNotContain("unrecognized descriptor shape", message, StringComparison.Ordinal);
        Assert.Equal(200, await GetAsync(host, "/acme")); // the protected path is unaffected
    }

    [Fact]
    public async Task IncompleteFromTheFirstDispatch_StartupGuardAnnouncesNothing()
    {
        // F-5 (4c) :138 (mutant 1064 [Survived] widens `&&` to `||`): with _lastComplete
        // null - nothing complete ever served yet - the widened condition enters the
        // announcement block and :148 dereferences _lastComplete.Routes.Count: a NRE on
        // the reload thread inside the change-token callback, which surfaces here through
        // the tick's dispatch. The startup guard (ruling 19:04Z) must hold: no crash,
        // no announcement without a complete snapshot, and the initial configuration
        // passes through. RED: tick.Reload throws NRE; tip: this whole shape is quiet.
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var (root, logs, tick) = StartUnitRoot(path);
        var completeness = new ConfigurationCompleteness(root, logs.CreateLogger("CredProx"));
        var inner = new RootWatchedFakeProvider(root, r => r["CredProx:Secrets:contoso-key"] is not null);
        inner.Arm();
        var sut = new CompletenessHeldProxyConfigProvider(
            inner, completeness, root, logs.CreateLogger("CredProx"));
        // Deliberate: NO pull before the break - _lastComplete stays null through the
        // whole incomplete phase, the exact startup-incomplete shape of ruling 19:04Z.

        WriteAtomically(path, Truncated);
        await WaitUntil(() => Task.FromResult(completeness.ShouldHold()), "the hold to come up");
        tick.Reload(); // gutted rebuild + dispatch: OnInnerChange runs with _lastComplete null
        await WaitUntil(() => Task.FromResult(inner.CurrentRouteCount == 0), "the gutted rebuild");
        Assert.Equal(0, RouteHoldLines(logs)); // startup guard: nothing announced, nothing crashed
        var startupPass = sut.GetConfig();
        Assert.Empty(startupPass.Routes); // the initial configuration passes through (:118)

        WriteAtomically(path, ConfigJson("acme"));
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is not null),
            "the file to load cleanly again");
        tick.Reload(); // post-recovery rebuild: the unseen clean config releases (silently)
        await WaitUntil(() => Task.FromResult(inner.CurrentRouteCount == 2), "the inner rebuild");
        Assert.Equal(2, sut.GetConfig().Routes.Count);
        Assert.Equal(0, RouteHoldLines(logs)); // never announced - the startup guard held throughout
    }

    [Fact]
    public async Task PullDuringStartupHold_RecordsTheUnseenConfig_ReleaseContractStillHolds()
    {
        // F-5 (4c) floor pin for :107/:109 (mutants 1051/1053 [Survived]). A pull while
        // held, before ANY inner dispatch, is the one production order where the pull-path
        // TryAdd is the config's only recorder (the gutted rebuild's token is never fired
        // here - no tick - so OnInnerChange never sees this object). What no contract-legal
        // IProxyConfigProvider then allows is the recorded gutted object being HANDED AGAIN
        // after the heal (every real rebuild is a fresh object whose dispatch records at
        // :137) - so the deletion mutants cannot be flipped by any contract-legal cell.
        // Named on the 4c row as by-design-unverified for those two ids; pinned here:
        // the pull reaches the record, the startup guard passes the config through, the
        // hold announces nothing without a complete snapshot, and release serves only
        // the post-recovery rebuild - gutted content is never served.
        var path = PathFor();
        WriteAtomically(path, ConfigJson("acme"));
        var (root, logs, tick) = StartUnitRoot(path);
        var completeness = new ConfigurationCompleteness(root, logs.CreateLogger("CredProx"));
        var inner = new RootWatchedFakeProvider(root, r => r["CredProx:Secrets:contoso-key"] is not null);
        inner.Arm();
        var sut = new CompletenessHeldProxyConfigProvider(
            inner, completeness, root, logs.CreateLogger("CredProx"));

        WriteAtomically(path, Truncated);
        await WaitUntil(() => Task.FromResult(completeness.ShouldHold()),
            "the failed reload to put the hold up before any pull or dispatch");
        var held = sut.GetConfig(); // :107/:109 path: holding, config unseen by OnInnerChange
        Assert.Equal(2, held.Routes.Count); // startup guard: the current content passes through

        tick.Reload(); // the gutted rebuild now dispatches; _lastComplete is still null
        await WaitUntil(() => Task.FromResult(inner.CurrentRouteCount == 0), "the gutted rebuild");
        Assert.Equal(0, RouteHoldLines(logs)); // no announcement yet: startup guard
        // Ruling 19:04Z shape: with no complete snapshot ever served there is nothing to
        // hold back - the gutted rebuild passes through (documented, asserted here so a
        // future change to the guard cannot flip this silently).
        Assert.Empty(sut.GetConfig().Routes);

        WriteAtomically(path, ConfigJson("acme"));
        await WaitUntil(
            () => Task.FromResult(root["CredProx:Secrets:contoso-key"] is not null),
            "the file to load cleanly again");
        tick.Reload(); // post-recovery rebuild drives the release
        await WaitUntil(() => Task.FromResult(inner.CurrentRouteCount == 2), "the inner rebuild");
        var released = sut.GetConfig();
        Assert.Equal(2, released.Routes.Count); // the post-recovery table, never a gutted one
        Assert.Equal(0, RouteHoldLines(logs)); // the whole episode ran under the startup guard
    }

    private (
        IConfigurationRoot Root,
        CapturingLoggerFactory Logs,
        ReloadableMemoryConfigurationProvider Tick) StartUnitRoot(params string[] jsonPaths)
    {
        var builder = new ConfigurationBuilder();
        foreach (var path in jsonPaths)
        {
            builder.AddJsonFile(path, optional: false, reloadOnChange: true);
        }

        // The d6 third lever as the host cells use it: an unrelated provider whose Reload()
        // fires the root token. A FAILED file reload never fires it (the reload aborts before
        // the token - that is the d6 mechanism), so the gutted rebuild is driven by this tick,
        // exactly like the KV tick drove it in the measurement runs. And deliberately no
        // OnLoadException handler: the completeness observer records the failure only when the
        // host has not tolerated it (Ignore means "their call, their outcome").
        builder.Add(new ReloadableMemoryConfigurationSource(new Dictionary<string, string?> { ["Probe:Tick"] = "0" }));
        var root = builder.Build();
        var tick = root.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single();
        return (root, new CapturingLoggerFactory(), tick);
    }

    /// <summary>
    /// Fold cells (j)(k)(l): the fake inner provider watching the root the way YARP's own
    /// ConfigurationConfigProvider does - every root reload rebuilds the content into a fresh
    /// IProxyConfig object with a fresh change token, and the old config's token expires, so
    /// the wrapper's inner-token re-arm chain fires exactly like it does with YARP. The content
    /// gate decides full vs empty from the root AT REBUILD TIME (the faithful gutted rebuild).
    /// Arm() registers the subscription, which is how the test chooses the dispatch order
    /// against the wrapper's own root-token callback (CancellationTokenSource runs callbacks
    /// in registration order).
    /// </summary>
    private sealed class RootWatchedFakeProvider(
        IConfiguration root,
        Func<IConfiguration, bool> hasFullTable,
        Func<IConfiguration, int>? completeRouteCount = null)
        : IProxyConfigProvider
    {
        private volatile FakeConfig _current = new(
            hasFullTable(root) ? completeRouteCount?.Invoke(root) ?? 2 : 0);

        public IProxyConfig GetConfig() => _current;
        public int CurrentRouteCount => _current.Routes.Count;

        public void Arm() => _ = ChangeToken.OnChange(root.GetReloadToken, () =>
        {
            var previous = _current;
            _current = new FakeConfig(
                hasFullTable(root) ? completeRouteCount?.Invoke(root) ?? 2 : 0);
            previous.Expire();
        });
    }

    private sealed class FakeConfig : IProxyConfig
    {
        private static int _next;

        private readonly CancellationTokenSource _cts = new();
        private readonly int _seq = Interlocked.Increment(ref _next);

        public FakeConfig(int routeCount)
        {
            Routes = routeCount == 0
                ? []
                : Enumerable.Range(0, routeCount).Select(i => new RouteConfig
                {
                    RouteId = $"fake-r{_seq}-{i}",
                    ClusterId = $"fake-c{_seq}-{i}",
                    Match = new RouteMatch { Path = $"/fake-r{_seq}-{i}/{{**catch-all}}" },
                }).ToList();
        }

        public IReadOnlyList<RouteConfig> Routes { get; }
        public IReadOnlyList<ClusterConfig> Clusters => [];
        public string RevisionId => $"fake-{_seq}";
        public IChangeToken ChangeToken => new CancellationChangeToken(_cts.Token);

        public void Expire() => _cts.Cancel();
    }

    // ---- host plumbing (same shapes ConfigReloadIntegrationTests proved) ------------------

    private sealed class CountingListener : IConfigChangeListener
    {
        private int _loaded;
        private int _applied;

        public int Loaded => Volatile.Read(ref _loaded);
        public int Applied => Volatile.Read(ref _applied);

        public void ConfigurationLoaded(IReadOnlyList<IProxyConfig> configurations) =>
            Interlocked.Increment(ref _loaded);

        public void ConfigurationApplied(IReadOnlyList<IProxyConfig> configurations) =>
            Interlocked.Increment(ref _applied);

        public void ConfigurationLoadingFailed(IProxyConfigProvider provider, Exception exception)
        {
        }

        public void ConfigurationApplyingFailed(IReadOnlyList<IProxyConfig> configurations, Exception exception)
        {
        }
    }

    private sealed class NeverToken : IChangeToken
    {
        public static readonly NeverToken Instance = new();
        public bool ActiveChangeCallbacks => false;
        public bool HasChanged => false;
        public IDisposable RegisterChangeCallback(Action<object?> state, object? _) => NullDisposable.Instance;

        private sealed class NullDisposable : IDisposable
        {
            public static readonly NullDisposable Instance = new();
            public void Dispose()
            {
            }
        }
    }

    private sealed class EmptyLateConfig : IProxyConfig
    {
        public IReadOnlyList<RouteConfig> Routes => [];
        public IReadOnlyList<ClusterConfig> Clusters => [];
        public string RevisionId => "late-empty";
        public IChangeToken ChangeToken => NeverToken.Instance;
    }

    private sealed class EmptyLateProvider : IProxyConfigProvider
    {
        private static readonly IProxyConfig Config = new EmptyLateConfig();

        public IProxyConfig GetConfig() => Config;
        public IChangeToken GetToken() => NeverToken.Instance;
    }

    /// <summary>
    /// Cell (i) shape: one route per INSTANCE, so two registrations of this one type are
    /// distinguishable by route id. Metadata points at the file config's real destination
    /// and credential, keeping the host's metadata validation quiet on the merged table.
    /// </summary>
    private sealed class TwinConfig : IProxyConfig
    {
        private readonly string _id;

        public TwinConfig(string id) => _id = id;

        public IReadOnlyList<RouteConfig> Routes => new[]
        {
            new RouteConfig
            {
                RouteId = _id,
                ClusterId = "r-acme",
                Match = new RouteMatch { Path = "/" + _id + "/{**catch-all}" },
                Metadata = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["CredProx.Destination"] = "r-acme",
                    ["CredProx.Credential"] = "contoso",
                },
            },
        };
        public IReadOnlyList<ClusterConfig> Clusters => [];
        public string RevisionId => _id;
        public IChangeToken ChangeToken => NeverToken.Instance;
    }

    private sealed class TwinProvider : IProxyConfigProvider
    {
        private static int _next;

        private readonly IProxyConfig _config =
            new TwinConfig("twin-" + Interlocked.Increment(ref _next));

        public IProxyConfig GetConfig() => _config;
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

using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;
using Xunit;
using Yarp.ReverseProxy.Configuration;

namespace CredProx.Tests;

/// <summary>
/// The config-lifecycle shape of a host that replaces <c>ISecretSource</c> with a source
/// not backed by configuration: what the startup disclosure may claim, and what the
/// completeness hold and the registry rebind triggers actually do in that shape. The
/// completeness tracker is built only inside the configuration-backed source and reached
/// only through that marker, so a replaced source leaves no tracker anywhere: every hold
/// gate short-circuits and the route-table wrapper passes through. The disclosure must say
/// exactly that — the registries and route table are NOT held over the configuration files,
/// and the single-watch registries rebind only on the host source's own change token.
/// </summary>
public sealed class ConfigLifecycleSecretSourceShapeTests
{
    /// <summary>
    /// A host-registered source: resolves from the same configuration (so the registries
    /// still bind) but implements only the public <see cref="ISecretSource"/> contract —
    /// no completeness marker, and its change token fires only when the host says so,
    /// exactly as the public contract (secret changes, not configuration reloads) requires.
    /// </summary>
    private sealed class PlainConfigSecretSource(IConfiguration configuration) : ISecretSource
    {
        private CancellationTokenSource _cts = new();

        public string Scheme => "secret";

        public ValueTask<string?> GetSecretAsync(string name, CancellationToken cancellationToken) =>
            new(configuration[$"CredProx:Secrets:{name}"]);

        public IChangeToken GetChangeToken() => new CancellationChangeToken(_cts.Token);

        public void SignalSecretChange()
        {
            var previous = Interlocked.Exchange(ref _cts, new CancellationTokenSource());
            previous.Cancel();
        }
    }

    private sealed class CollectingLogger<T> : ILogger<T>
    {
        public List<string> Messages { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) => Messages.Add(formatter(state, exception));
    }

    private static Dictionary<string, string?> ValidEntries() => new()
    {
        ["CredProx:Credentials:contoso:Type"] = "StaticKey",
        ["CredProx:Credentials:contoso:Secret"] = "secret:contoso-key",
        ["CredProx:Credentials:contoso:Name"] = "X-Contoso",
        ["CredProx:Secrets:contoso-key"] = "value",
        ["CredProx:Destinations:acme:Template"] = "https://{partition}.acme.example/",
        ["CredProx:Destinations:acme:Partition"] = "header:X-Env",
        ["CredProx:Destinations:acme:Allowed:0"] = "prod",
    };

    private static (IServiceProvider Services, IConfiguration Configuration, PlainConfigSecretSource Source)
        BuildHostShape(
            IConfiguration? configuration = null,
            Dictionary<string, string?>? entries = null)
    {
        var usedEntries = entries ?? ValidEntries();
        var config = configuration
            ?? new ConfigurationBuilder().AddInMemoryCollection(usedEntries).Build();

        var hostSource = new PlainConfigSecretSource(config);
        var services = new ServiceCollection();
        // Host registers its own source first: the built-in registration is a TryAdd, so
        // this is exactly the replacement shape the startup disclosure addresses.
        services.AddSingleton<ISecretSource>(hostSource);
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(config);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxOAuth();
        services.AddCredProxCredentials(config);
        services.AddSingleton(new DestinationBinder(
            config, [new HeaderPartitionSourceFactory()]).Bind());
        return (services.BuildServiceProvider(), config, hostSource);
    }

    private static CredProxStartupValidator Validator(
        IServiceProvider services,
        IConfiguration configuration,
        ILogger<CredProxStartupValidator> logger) =>
        new(
            services,
            [],
            configuration,
            services.GetRequiredService<SecretReferenceValidator>(),
            services.GetServices<IPresetSource>(),
            logger);

    [Fact]
    public async Task ReplacedSecretSource_StartupDisclosure_DoesNotClaimTheHoldStaysActive()
    {
        // The shape: a non-configuration-backed ISecretSource wins registration, so no
        // completeness tracker exists — every registry hold gate short-circuits and the
        // route-table wrapper holds nothing. The startup line must not announce the
        // registry and route-table parts as active in exactly that shape.
        var (services, config, _) = BuildHostShape();
        var logger = new CollectingLogger<CredProxStartupValidator>();

        await Validator(services, config, logger).StartAsync(default);

        Assert.Contains(
            logger.Messages,
            m => m.Contains("is not backed by configuration", StringComparison.Ordinal));
        Assert.DoesNotContain(
            logger.Messages,
            m => m.Contains(
                "the registry and route-table parts stay active over the configuration files",
                StringComparison.Ordinal));
        Assert.Contains(
            logger.Messages,
            m => m.Contains("the completeness hold is inactive", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ReplacedSecretSource_StartupDisclosure_NamesTheRebindTriggerCoupling()
    {
        // The credential, destination and connection registries watch only the replaced
        // source's change token; the caller and kill-switch registries additionally follow
        // configuration reloads, so a switch edit lands on reload while a revocation still
        // waits on the host source. The disclosure must name this coupling instead of
        // leaving the operator to assume reload liveness.
        var (services, config, _) = BuildHostShape();
        var logger = new CollectingLogger<CredProxStartupValidator>();

        await Validator(services, config, logger).StartAsync(default);

        Assert.Contains(
            logger.Messages,
            m => m.Contains(
                "rebind only when that source's own change token fires",
                StringComparison.Ordinal));
    }

    [Fact]
    public void RouteTableWrapper_WithoutACompletenessTracker_PassesTheInnerConfigurationThrough()
    {
        // The wrapper is still registered in the replaced-source shape but receives a
        // null tracker (the marker cast finds none), and with it every call is plain
        // pass-through — the route-table part of the hold demonstrably does nothing here.
        // Kept as the behavioral witness for the disclosure's wording.
        var inner = new StubProxyConfigProvider(new ProxySpec(
            [new RouteConfig { RouteId = "r1", ClusterId = "cluster-1", Match = new RouteMatch { Path = "/x" } }]));
        var wrapper = new CompletenessHeldProxyConfigProvider(
            inner,
            completeness: null,
            new ConfigurationBuilder().Build(),
            NullLogger.Instance);

        var served = wrapper.GetConfig();

        Assert.Equal(["cluster-1"], served.Routes.Select(r => r.ClusterId));
    }

    private sealed record ProxySpec(IReadOnlyList<RouteConfig> Routes);

    private sealed class StubProxyConfigProvider(ProxySpec spec) : IProxyConfigProvider
    {
        public IProxyConfig GetConfig() => new StubConfig(spec.Routes);

        private sealed class StubConfig(IReadOnlyList<RouteConfig> routes) : IProxyConfig
        {
            public IReadOnlyList<RouteConfig> Routes { get; } = routes;
            public IReadOnlyList<ClusterConfig> Clusters { get; } = [];
            public IChangeToken ChangeToken { get; } =
                new CancellationChangeToken(new CancellationTokenSource().Token);
        }
    }

    [Fact]
    public void KillSwitchRebind_FollowsConfigurationReloads_AndTheReplacedSourceToken()
    {
        // The coupling after the fix, pinned: with a replaced source the kill switch
        // follows configuration reloads (the caller registry's story) AND the host
        // source's own token. The old cell pinned the opposite half — a reload that never
        // reached the provider — which left an operator switch edit dead until the host
        // announced it; the reloaded half below is what the disclosure now promises. A
        // fired token still rebinds unheld (no tracker can hold it); a never-firing token
        // no longer freezes the switch.
        var entries = ValidEntries();
        entries["CredProx:KillSwitch:Clusters:0"] = "acme";
        var source = new ReloadableMemoryConfigurationSource(entries);
        var config = new ConfigurationBuilder().Add(source).Build();
        var reloadable = config.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single();
        var hostSource = new PlainConfigSecretSource(config);
        var provider = new KillSwitchRegistryProvider(
            new KillSwitchBinder(config),
            hostSource,
            new CollectingLogger<KillSwitchRegistryProvider>(),
            configuration: config);

        Assert.True(provider.Current.IsClusterDisabled("acme"));

        // A configuration reload now reaches this provider: the switch follows the edit
        // even though the replaced source never signals.
        reloadable.Set("CredProx:KillSwitch:Clusters:0", "beta");
        reloadable.Reload();
        Assert.True(provider.Current.IsClusterDisabled("beta"));
        Assert.False(provider.Current.IsClusterDisabled("acme"));

        // The host source firing its token still rebinds, and nothing holds it — no
        // tracker exists. Point the value back first so this half proves a rebind, not
        // a no-op.
        reloadable.Set("CredProx:KillSwitch:Clusters:0", "acme");
        hostSource.SignalSecretChange();
        Assert.True(provider.Current.IsClusterDisabled("acme"));
        Assert.False(provider.Current.IsClusterDisabled("beta"));
    }
}

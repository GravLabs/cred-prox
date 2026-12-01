using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;
using Yarp.ReverseProxy.Configuration;

namespace CredProx.Tests;

/// <summary>
/// The startup gate (§3.3 "Validation"): registries bind eagerly, secret declarations are
/// shape-checked, and every YARP <c>CredProx.*</c> metadata reference resolves — all
/// problems arrive in one failure, naming references, never values.
/// </summary>
public sealed class CredProxStartupValidatorTests
{
    private sealed class CollectingLogger : ILogger<CredProxStartupValidator>
    {
        public List<string> Messages { get; } = [];

        /// <summary>Level-pinned witness for cells that pin a line to one level (the caller-admission line).</summary>
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var message = formatter(state, exception);
            Messages.Add(message);
            Entries.Add((logLevel, message));
        }
    }

    /// <summary>A proxy configuration face for the stub provider (YARP exposes no concrete one).</summary>
    private sealed record ProxySpec(
        IReadOnlyList<RouteConfig>? Routes = null,
        IReadOnlyList<ClusterConfig>? Clusters = null);

    private sealed class StubProxyConfigProvider(ProxySpec spec) : IProxyConfigProvider
    {
        public IProxyConfig GetConfig() => new StubProxyConfig(spec);

        private sealed class StubProxyConfig(ProxySpec spec) : IProxyConfig
        {
            public IReadOnlyList<RouteConfig> Routes { get; } = spec.Routes ?? [];
            public IReadOnlyList<ClusterConfig> Clusters { get; } = spec.Clusters ?? [];
            public Microsoft.Extensions.Primitives.IChangeToken ChangeToken { get; } =
                new Microsoft.Extensions.Primitives.CancellationChangeToken(default);

            public void Dispose()
            {
            }
        }
    }

    private readonly CollectingLogger _logger = new();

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

    private static ServiceProvider BuildServices(
        IConfiguration configuration,
        Action<Dictionary<string, string?>>? mutate = null,
        Action<IServiceCollection>? mutateServices = null)
    {
        var entries = ValidEntries();
        mutate?.Invoke(entries);
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(entries)
            .Build();

        var services = new ServiceCollection();
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(config);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxOAuth();
        services.AddCredProxCredentials(config);
        services.AddSingleton(new DestinationBinder(
            config, [new HeaderPartitionSourceFactory()]).Bind());
        mutateServices?.Invoke(services);
        return services.BuildServiceProvider();
    }

    /// <summary>An OAuth preset in a source, not in configuration — invisible to the secret scan unless referenced.</summary>
    private sealed class AcmeOAuthPresetSource : IPresetSource
    {
        public bool TryGetPreset(string name, out System.Text.Json.JsonElement preset)
        {
            if (name == "acme-oauth")
            {
                preset = System.Text.Json.JsonDocument.Parse("""
                {
                  "Type": "OAuthClientCredentials",
                  "TokenEndpoint": "https://accounts.acme.example/token",
                  "ClientSecret": "secret:acme-client-secret"
                }
                """).RootElement.Clone();
                return true;
            }

            preset = default;
            return false;
        }
    }

    private CredProxStartupValidator Validator(
        IServiceProvider services,
        IConfiguration configuration,
        params ProxySpec[] proxyConfigs) =>
        new(
            services,
            proxyConfigs.Select(c => (IProxyConfigProvider)new StubProxyConfigProvider(c)),
            configuration,
            services.GetRequiredService<SecretReferenceValidator>(),
            services.GetServices<CredProx.Abstractions.IPresetSource>(),
            _logger);

    private static IConfiguration Config(params (string Key, string? Value)[] extra)
    {
        var entries = ValidEntries();
        foreach (var (key, value) in extra)
        {
            entries[key] = value;
        }

        return new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
    }

    [Fact]
    public async Task ValidConfiguration_Passes()
    {
        var configuration = Config();
        using var services = BuildServices(configuration);
        var validator = Validator(
            services,
            configuration,
            new ProxySpec(
                [
                    new RouteConfig
                    {
                        RouteId = "r1",
                        Metadata = new Dictionary<string, string>
                        {
                            [CredProxMetadata.Credential] = "contoso",
                            [CredProxMetadata.Destination] = "acme",
                        },
                    },
                ],
                [new ClusterConfig { ClusterId = "c1" }]));

        await validator.StartAsync(default);
    }

    [Fact]
    public async Task RouteWithUnknownCredential_FailsNamingRouteAndReference()
    {
        var configuration = Config();
        using var services = BuildServices(configuration);
        var validator = Validator(
            services,
            configuration,
            new ProxySpec(
                [
                    new RouteConfig
                    {
                        RouteId = "r1",
                        Metadata = new Dictionary<string, string> { [CredProxMetadata.Credential] = "ghost" },
                    },
                ]));

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));
        Assert.Contains("r1", error.Message);
        Assert.Contains("ghost", error.Message);
    }

    [Fact]
    public async Task RouteWithUnknownDestination_Fails()
    {
        var configuration = Config();
        using var services = BuildServices(configuration);
        var validator = Validator(
            services,
            configuration,
            new ProxySpec(
                [
                    new RouteConfig
                    {
                        RouteId = "r2",
                        Metadata = new Dictionary<string, string> { [CredProxMetadata.Destination] = "ghost" },
                    },
                ]));

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));
        Assert.Contains("r2", error.Message);
        Assert.Contains("ghost", error.Message);
    }

    [Fact]
    public async Task ClusterWithUnknownConnection_Fails()
    {
        var configuration = Config();
        using var services = BuildServices(configuration);
        var validator = Validator(
            services,
            configuration,
            new ProxySpec(Clusters:
            [
                new ClusterConfig
                {
                    ClusterId = "c9",
                    Metadata = new Dictionary<string, string> { [CredProxMetadata.Connection] = "ghost" },
                },
            ]));

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));
        Assert.Contains("c9", error.Message);
        Assert.Contains("ghost", error.Message);
    }

    [Fact]
    public async Task CredentialWithUnknownConnection_Fails()
    {
        // Only token-making credential types carry a Connection (StaticKey has none).
        Action<Dictionary<string, string?>> mutate = entries =>
        {
            entries["CredProx:Credentials:contoso:Type"] = "OAuthClientCredentials";
            entries["CredProx:Credentials:contoso:TokenEndpoint"] = "https://token.example/token";
            entries["CredProx:Credentials:contoso:ClientId"] = "cid";
            entries["CredProx:Credentials:contoso:ClientSecret"] = "secret:contoso-key";
            entries["CredProx:Credentials:contoso:Connection"] = "nowhere";
            // Name and Secret are StaticKey keys (OAuth uses ClientSecret and computes
            // Name). M16 rejects the leftovers, so the switch drops them — the connection
            // error below is the point of this test.
            entries.Remove("CredProx:Credentials:contoso:Name");
            entries.Remove("CredProx:Credentials:contoso:Secret");
        };
        var configuration = Config(
            ("CredProx:Credentials:contoso:Type", "OAuthClientCredentials"),
            ("CredProx:Credentials:contoso:TokenEndpoint", "https://token.example/token"),
            ("CredProx:Credentials:contoso:ClientId", "cid"),
            ("CredProx:Credentials:contoso:ClientSecret", "secret:contoso-key"),
            ("CredProx:Credentials:contoso:Connection", "nowhere"));
        using var services = BuildServices(configuration, mutate);
        var validator = Validator(
            services,
            configuration,
            new ProxySpec(
                [
                    new RouteConfig
                    {
                        RouteId = "r1",
                        Metadata = new Dictionary<string, string> { [CredProxMetadata.Credential] = "contoso" },
                    },
                ]));

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));
        Assert.Contains("nowhere", error.Message);
    }

    [Fact]
    public async Task NestedSecretDeclaration_FailsNamingTheConfigPath()
    {
        var configuration = Config(
            ("CredProx:Credentials:contoso:Secret", "secret:a{secret:b}c"));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));
        Assert.Contains("nested secret reference", error.Message);
        Assert.Contains("Credentials:contoso:Secret", error.Message);
    }

    [Fact]
    public async Task FullyDynamicSecretDeclaration_LogsWarning()
    {
        var configuration = Config(
            ("CredProx:Credentials:contoso:Secret", "secret:{partition}"));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        await validator.StartAsync(default); // a warning, not a failure

        Assert.Contains(_logger.Messages, m => m.Contains("fully-dynamic"));
    }

    [Fact]
    public async Task AllProblems_AreCollectedIntoOneFailure()
    {
        var configuration = Config(("CredProx:Credentials:contoso:Secret", "secret:a{secret:b}c"));
        using var services = BuildServices(configuration);
        var validator = Validator(
            services,
            configuration,
            new ProxySpec(
                [
                    new RouteConfig
                    {
                        RouteId = "r-bad",
                        Metadata = new Dictionary<string, string> { [CredProxMetadata.Credential] = "ghost" },
                    },
                ]));

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));
        Assert.Contains("r-bad", error.Message);
        Assert.Contains("nested secret reference", error.Message);
    }

    // A host-defined OAuth preset introducing a secret reference — the shape a community
    // preset takes (the library itself ships none since 0.4.0).
    private static readonly (string Key, string? Value)[] AcmeOAuthPreset =
    [
        ("CredProx:Presets:acme-oauth:Type", "OAuthClientCredentials"),
        ("CredProx:Presets:acme-oauth:TokenEndpoint", "https://accounts.acme.example/token"),
        ("CredProx:Presets:acme-oauth:ClientSecret", "secret:acme-client-secret"),
    ];

    [Fact]
    public async Task PresetIntroducedSecret_UnconfiguredAtHost_FailsStartup()
    {
        // §5.2 "Presets" through the hosted gate: the scan runs on the preset-composed
        // view, so a secret reference the preset introduces must resolve through the
        // host's secret source exactly like one the host wrote itself.
        var configuration = Config(
            [.. AcmeOAuthPreset,
                ("CredProx:Credentials:music:Preset", "acme-oauth"),
                ("CredProx:Credentials:music:ClientId", "cid")]);
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));
        Assert.Contains("acme-client-secret", error.Message);
    }

    [Fact]
    public async Task PresetIntroducedSecret_ConfiguredAtHost_Starts()
    {
        var configuration = Config(
            [.. AcmeOAuthPreset,
                ("CredProx:Credentials:music:Preset", "acme-oauth"),
                ("CredProx:Credentials:music:ClientId", "cid"),
                ("CredProx:Secrets:acme-client-secret", "value")]);
        // The host's secret source must carry the name the preset introduces — that is
        // the whole point of the rule, so the service's config gets it too.
        using var services = BuildServices(
            configuration,
            e => e["CredProx:Secrets:acme-client-secret"] = "value");
        var validator = Validator(services, configuration);

        await validator.StartAsync(default);
    }

    [Fact]
    public async Task NullPresetReference_OptsOut_SecretlessVariantStarts()
    {
        // The managed-identity overlay shape as behavior: the overlay nulls the base
        // config's Preset, so the secretless variant neither binds the preset's fields
        // nor inherits its secret reference. The preset lives in a source, not in
        // configuration — unreferenced, it stays invisible to the secret scan.
        var baseEntries = ValidEntries();
        baseEntries["CredProx:Credentials:graph:Preset"] = "acme-oauth";
        baseEntries["CredProx:Credentials:graph:ClientId"] = "cid";

        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(baseEntries)
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["CredProx:Credentials:graph:Preset"] = null,
                ["CredProx:Credentials:graph:ClientId"] = null,
                ["CredProx:Credentials:graph:Type"] = "TokenCredential",
                ["CredProx:Credentials:graph:Scope"] = "https://graph.microsoft.com/.default",
            })
            .Build();
        using var services = BuildServices(
            configuration,
            mutateServices: s => s.AddSingleton<IPresetSource>(new AcmeOAuthPresetSource()));
        var validator = Validator(services, configuration);

        await validator.StartAsync(default);
    }

    // --- M31 mutation triage: the eager-resolution catches and the caller-route /
    // dynamic-shape edges. Every registry whose bind can throw gets a witness that its
    // failures land in the collected startup report (a swallowed catch would turn a
    // loud startup failure back into a first-request surprise); the caller operation
    // Route cross-check is pinned both ways; and the fully-dynamic warning fires only on
    // shapes with no literal left, never on templates with literal affixes. ---

    [Fact]
    public async Task BrokenCredentialsSection_LandsInStartupReport()
    {
        var configuration = Config();
        using var services = BuildServices(
            configuration,
            mutate: e => e["CredProx:Credentials:broken:Type"] = "Magic");
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));

        Assert.Contains("broken", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task BrokenDestinationsSection_LandsInStartupReport()
    {
        var configuration = Config();
        using var services = BuildServices(
            configuration,
            mutateServices: s => s.AddSingleton<DestinationRegistry>(
                _ => throw new OptionsValidationException("Destinations", typeof(DestinationRegistry), ["simulated destination bind failure"])));
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));

        Assert.Contains("simulated destination bind failure", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task BrokenConnectionsSection_LandsInStartupReport()
    {
        var configuration = Config();
        using var services = BuildServices(
            configuration,
            mutateServices: s => s.AddSingleton<ConnectionRegistry>(
                _ => throw new OptionsValidationException("Connections", typeof(ConnectionRegistry), ["simulated connection bind failure"])));
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));

        Assert.Contains("simulated connection bind failure", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task BrokenCallersSection_LandsInStartupReport()
    {
        // The caller registry is optional, but when it is registered its bind failure is
        // a startup failure — resolved eagerly here precisely for that reason.
        var configuration = Config();
        using var services = BuildServices(
            configuration,
            mutateServices: s => s.AddSingleton<CallerRegistry>(
                _ => throw new OptionsValidationException("Callers", typeof(CallerRegistry), ["caller 'app-a' has no keys"])));
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));

        Assert.Contains("caller 'app-a' has no keys", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task BrokenKillSwitchSection_LandsInStartupReport()
    {
        // M18: an unreadable switch is a startup failure, never an unarmed switch.
        var configuration = Config();
        using var services = BuildServices(
            configuration,
            mutateServices: s => s.AddSingleton<KillSwitchRegistry>(
                _ => throw new OptionsValidationException("KillSwitch", typeof(KillSwitchRegistry), ["simulated kill switch bind failure"])));
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));

        Assert.Contains("simulated kill switch bind failure", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CallerOperation_UnknownRoute_Fails()
    {
        var extras = new (string Key, string? Value)[]
        {
            ("CredProx:Callers:app-a:Keys:0:KeyId", "k1"),
            ("CredProx:Callers:app-a:Keys:0:KeyHash", "sha256:" + new string('a', 64)),
            ("CredProx:Callers:app-a:Operations:0:Route", "ghost-route"),
            ("CredProx:Callers:app-a:Operations:0:Methods:0", "GET"),
        };
        var configuration = Config(extras);
        using var services = BuildServices(
            configuration,
            mutate: e => { foreach (var (key, value) in extras) e[key] = value; },
            mutateServices: s => s.AddCredProxCallerAuthentication(Config(extras)));
        var validator = Validator(
            services,
            configuration,
            new ProxySpec([new RouteConfig { RouteId = "r1" }]));

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));

        Assert.Contains("caller 'app-a' declares an operation for unknown route 'ghost-route'", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task CallerOperation_ExistingRoute_Starts()
    {
        var extras = new (string Key, string? Value)[]
        {
            ("CredProx:Callers:app-a:Keys:0:KeyId", "k1"),
            ("CredProx:Callers:app-a:Keys:0:KeyHash", "sha256:" + new string('a', 64)),
            ("CredProx:Callers:app-a:Operations:0:Route", "r1"),
            ("CredProx:Callers:app-a:Operations:0:Methods:0", "GET"),
        };
        var configuration = Config(extras);
        using var services = BuildServices(
            configuration,
            mutate: e => { foreach (var (key, value) in extras) e[key] = value; },
            mutateServices: s => s.AddCredProxCallerAuthentication(Config(extras)));
        var validator = Validator(
            services,
            configuration,
            new ProxySpec([new RouteConfig { RouteId = "r1" }]));

        await validator.StartAsync(default);
    }

    [Fact]
    public async Task EmptyMetadataValues_AreOptOuts_NotUnknownReferences()
    {
        // An empty CredProx.Credential / CredProx.Destination value opts out of that
        // cross-check; it is not a reference to the empty name.
        var configuration = Config();
        using var services = BuildServices(configuration);
        var validator = Validator(
            services,
            configuration,
            new ProxySpec(
                [
                    new RouteConfig
                    {
                        RouteId = "r1",
                        Metadata = new Dictionary<string, string>
                        {
                            [CredProxMetadata.Credential] = string.Empty,
                            [CredProxMetadata.Destination] = string.Empty,
                        },
                    },
                ]));

        await validator.StartAsync(default);
    }

    [Fact]
    public async Task LiteralSecretDeclaration_NoDynamicWarning()
    {
        var configuration = Config();
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        await validator.StartAsync(default);

        Assert.DoesNotContain(_logger.Messages, m => m.Contains("fully-dynamic", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("secret:tok-{partition}")]  // literal prefix survives the placeholder strip
    [InlineData("secret:{partition}-suffix")] // literal suffix survives the closing brace
    public async Task TemplateSecretDeclaration_NoDynamicWarning(string declaration)
    {
        // Only shapes with no literal residue admit every name; a template anchored by
        // any literal is bounded and must start silently.
        var configuration = Config(("CredProx:Credentials:contoso:Secret", declaration));
        using var services = BuildServices(
            configuration,
            mutate: e => e["CredProx:Credentials:contoso:Secret"] = declaration);
        var validator = Validator(services, configuration);

        await validator.StartAsync(default);

        Assert.DoesNotContain(_logger.Messages, m => m.Contains("fully-dynamic", StringComparison.Ordinal));
    }

    // ---- the CredProx.Operations add-on refusal (ADR-0005): a configured operations
    // section without its feature fails startup naming the package, never sits inert ----

    [Fact]
    public async Task ThrottlingSection_WithoutTheOperationsAddOn_RefusesAtStartup()
    {
        var configuration = Config(("CredProx:Throttling:PermitsPerInterval", "10"));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Contains(
            "The 'CredProx:Throttling' section needs the CredProx.Operations package: "
            + "install it and call .AddOperations().",
            error.Message);
    }

    [Fact]
    public async Task ResilienceSection_WithoutTheOperationsAddOn_RefusesAtStartup()
    {
        var configuration = Config(("CredProx:Resilience:MaxRetries", "2"));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Contains(
            "The 'CredProx:Resilience' section needs the CredProx.Operations package: "
            + "install it and call .AddOperations().",
            error.Message);
    }

    [Fact]
    public async Task HealthSection_WithoutTheOperationsAddOn_RefusesAtStartup()
    {
        var configuration = Config(("CredProx:Health:CertWarningDays", "30"));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Contains(
            "The 'CredProx:Health' section needs the CredProx.Operations package: "
            + "install it and call .AddOperations().",
            error.Message);
    }

    [Fact]
    public async Task HealthSection_WithOneBuiltInProbeOnly_StillRefusesAtStartup()
    {
        // The health refusal requires both built-in probes; a lone probe (custom or a
        // partial registration) must not silence it.
        var configuration = Config(("CredProx:Health:CertWarningDays", "30"));
        using var services = BuildServices(
            configuration,
            mutateServices: s => s.AddSingleton<ICredentialHealthProbe>(
                sp => new TokenObtainableProbe(
                    sp.GetRequiredService<CredentialRegistryProvider>(),
                    NullLogger<TokenObtainableProbe>.Instance)));
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Contains("The 'CredProx:Health' section needs the CredProx.Operations package", error.Message);
        Assert.Contains("call .AddOperations().", error.Message);
    }

    [Fact]
    public async Task MeteringSection_WithoutTheOperationsAddOn_RefusesAtStartup()
    {
        // M50 fold LOW-3: refusing with the package message (not the unknown-section text)
        // is also the witness that "Metering" rides CoreSections — an unknown section is
        // rejected as unknown, never as a missing package.
        var configuration = Config(("CredProx:Metering:MaxUsageParseBytes", "1048576"));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Contains(
            "The 'CredProx:Metering' section needs the CredProx.Operations package: "
            + "install it and call .AddOperations().",
            error.Message);
    }

    [Fact]
    public async Task MeteringSection_WithTheResponseFeatureRegistered_IsAccepted()
    {
        // M50 fold LOW-3: the acceptance arm of the same gate — with the add-on's response
        // feature registered, a configured CredProx:Metering starts cleanly.
        var configuration = Config(("CredProx:Metering:MaxUsageParseBytes", "1048576"));
        using var services = BuildServices(configuration, mutateServices: s =>
        {
            s.AddSingleton(new CredProxMeteringReloadGuard(
                configuration, NullLogger<CredProxMeteringReloadGuard>.Instance));
            s.AddSingleton<IResponseFeature>(sp => new CredProxMeteringResponseFeature(
                sp,
                new CredProxMeteringOptions(),
                NullLogger<CredProxMeteringResponseFeature>.Instance));
        });
        var validator = Validator(services, configuration);

        await validator.StartAsync(default); // no throw: the section is accepted with the add-on
    }

    [Theory]
    [InlineData("CredProx:Throttling", "true")] // JSON "Throttling":"true" or env CredProx__Throttling=true
    [InlineData("CredProx:Resilience", "on")]
    [InlineData("CredProx:Health", "")]         // empty env value — the key is still present
    [InlineData("CredProx:Metering", "true")]
    public async Task OperationsSectionWrittenAsOneValue_RefusesAtStartup(string path, string value)
    {
        // An operations section written as a scalar carries the operator's intent but
        // has no child keys, so AddOperations registers no leg for it. Serving anyway
        // would leave the intended throttle/resilience/health/metering control inert —
        // exactly what the leg guard exists to prevent — so startup must refuse it by
        // name instead of only refusing the with-children shape.
        var configuration = Config((path, value));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Contains(
            $"The '{path}' section carries no settings under it",
            error.Message);
    }

    [Fact]
    public async Task OperationsSectionWrittenAsNullEntry_RefusesAtStartup()
    {
        // "CredProx": { "Health": null } — the key is materialized with a null value.
        // Same inert-control trap as the scalar: present, childless, no leg registered.
        var configuration = Config(("CredProx:Health", null));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Contains(
            "The 'CredProx:Health' section carries no settings under it",
            error.Message);
    }

    [Fact]
    public void OperationsSectionsWrittenWithoutSettings_AreAllMaterializedAsKeys()
    {
        // Observed configuration-layer fact behind the refusal's predicate: every
        // childless shape the audit names — scalar value, null value, and empty object
        // — materializes as a key entry (the empty object and the null as null-valued
        // keys), none as children. So a key-presence check reaches all three shapes,
        // and none of them is the truly-absent shape the leg stays off for. Checked
        // once here at the layer that decides it, not assumed.
        var json = """{"CredProx":{"Metering":{},"Health":null,"Throttling":"true"}}""";
        var root = new ConfigurationBuilder()
            .AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json)))
            .Build();

        foreach (var path in new[] { "CredProx:Metering", "CredProx:Health", "CredProx:Throttling" })
        {
            var section = root.GetSection(path);
            Assert.Empty(section.GetChildren());
            Assert.Contains(
                root.AsEnumerable(),
                kv => kv.Key.Equals(path, StringComparison.OrdinalIgnoreCase));
        }

        Assert.Equal("true", root["CredProx:Throttling"]);
        Assert.Null(root["CredProx:Metering"]);
        Assert.Null(root["CredProx:Health"]);
    }

    [Fact]
    public async Task AllThreeOperationsSections_WithoutTheAddOn_RefuseTogether()
    {
        var configuration = Config(
            ("CredProx:Throttling:PermitsPerInterval", "10"),
            ("CredProx:Resilience:MaxRetries", "2"),
            ("CredProx:Health:CertWarningDays", "30"));
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Equal(
            3,
            error.Failures.Count(f => f.Contains("CredProx.Operations package", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task OperationsSections_WithTheAddOnRegistered_Pass()
    {
        var configuration = Config(
            ("CredProx:Throttling:PermitsPerInterval", "10"),
            ("CredProx:Resilience:MaxRetries", "2"),
            ("CredProx:Health:CertWarningDays", "30"));
        using var services = BuildServices(
            configuration,
            mutateServices: s =>
            {
                // The certificate probe reads the connection registry; this minimal
                // harness has no connections section, so supply the empty registry the
                // full host entry point would bind.
                var secretSource = new ConfigurationSecretSource(configuration);
                s.AddSingleton(new ConnectionRegistryProvider(
                    new ConnectionBinder(
                        configuration,
                        new SecretAccessorFactory(secretSource),
                        NullLoggerFactory.Instance),
                    secretSource,
                    NullLogger<ConnectionRegistryProvider>.Instance));
                s.AddCredProxThrottling(configuration);
                s.AddCredProxResilience(configuration);
                s.AddCredProxHealthProbes(configuration);
            });
        var validator = Validator(services, configuration);

        await validator.StartAsync(default);
    }

    [Fact]
    public async Task CoreOnlyHost_EnumerableFeatureReadsAreNull_SectionStillRefused()
    {
        // F-5 (4c) validator :296/:299/:302 (mutants 5107/5109/5111, fold survivors).
        // A core-only host has no registrations for the add-on's abstractions, and
        // MS.DI GetService(typeof(IEnumerable<T>)) returns NULL at zero registrations
        // (GetServices<T>() is the non-null API) - the "?? []" fallbacks are live code,
        // not dead: remove one and the gate NREs before the operator ever sees the
        // missing-package refusal. The full test host keeps these ids alive because
        // something there registers the contracts; this wrapper makes the host
        // observably core-only for exactly the three reads the gate performs.
        var configuration = Config(("CredProx:Throttling:PermitsPerInterval", "10"));
        using var services = BuildServices(configuration);
        var validator = Validator(new CoreOnlyHost(services), configuration);

        var error = await Assert.ThrowsAsync<OptionsValidationException>(
            () => validator.StartAsync(default));
        Assert.Equal("CredProx", error.OptionsName); // :168 - the name every refusal carries
        Assert.Contains(
            "The 'CredProx:Throttling' section needs the CredProx.Operations package: ",
            error.Message);
    }

    [Fact]
    public async Task UnwrappedProviderWarning_MergesBothSourcesJoinedByCommaSpace()
    {
        // F-5 (4c) validator :231-233 (mutant 5076, fold survivor): the runtime-unwrapped
        // provider (a constructor provider that is not completeness-held) and the
        // registration-time skipped names merge into ONE warning, joined with ", ".
        // Emptying the separator glues operator-visible names together; Contains checks
        // each name survives that, so the whole formatted line is pinned here.
        var configuration = Config();
        using var services = BuildServices(configuration, mutateServices: s =>
            s.AddSingleton(new ProxyConfigUnwrappedRegistrations(["Zeta.Provider", "Alpha.Provider"])));
        var validator = Validator(services, configuration, new ProxySpec(
            [new RouteConfig
            {
                RouteId = "r1",
                ClusterId = "c1",
                Match = new RouteMatch { Path = "/r1/{**catch-all}" },
                Metadata = new Dictionary<string, string>
                {
                    [CredProxMetadata.Credential] = "contoso",
                    [CredProxMetadata.Destination] = "acme",
                },
            }],
            [new ClusterConfig { ClusterId = "c1" }]));

        await validator.StartAsync(default); // the gap is a warning, not a failure

        var warning = Assert.Single(_logger.Entries,
            e => e.Level == LogLevel.Warning && e.Message.Contains("not wrapped", StringComparison.Ordinal));
        Assert.Equal(
            "CredProx completeness hold: proxy configuration provider(s) "
            + $"{typeof(StubProxyConfigProvider).FullName}, Zeta.Provider, Alpha.Provider "
            + "are not wrapped by the completeness hold (registered after AddCredProx, keyed, "
            + "or outside its chain); their route tables are not protected when a configuration "
            + "file fails to load.",
            warning.Message);
    }

    /// <summary>
    /// F-5 (4c): observably core-only. Returns null for exactly the three enumerable
    /// feature reads RejectUnregisteredOperationsSections makes - what MS.DI itself
    /// returns for those types on a host without the add-on - and delegates everything
    /// else unchanged, so the rest of the gate runs against the real services.
    /// </summary>
    private sealed class CoreOnlyHost(IServiceProvider inner) : IServiceProvider
    {
        public object? GetService(Type serviceType)
        {
            if (serviceType == typeof(IEnumerable<IPipelineFeature>)
                || serviceType == typeof(IEnumerable<ICredentialHealthProbe>)
                || serviceType == typeof(IEnumerable<IResponseFeature>))
            {
                return null;
            }

            return inner.GetService(serviceType);
        }
    }

    // ---- the caller-admission startup line: one Information line naming the LIVE
    // admission mechanisms, so a missing one is visible (configuration cannot tell an
    // empty section from an absent one). Names only — never configuration values. ----

    private sealed class F4StubAuthenticator : ICallerAuthenticator
    {
        public string CredentialRequirementHint => "f4 stub credential";

        public ValueTask<CallerAuthenticationResult> AuthenticateAsync(
            Microsoft.AspNetCore.Http.HttpContext context, CancellationToken cancellationToken)
            => ValueTask.FromResult(CallerAuthenticationResult.NoCredential());
    }

    private List<(LogLevel Level, string Message)> AdmissionLines() => _logger.Entries
        .Where(e => e.Level == LogLevel.Information && e.Message.Contains("caller admission", StringComparison.Ordinal))
        .ToList();

    [Fact]
    public async Task CallerAdmissionLine_KeysAndTokens_AreBothNamedAndNoConfigValueAppears()
    {
        var keyHash = "sha256:" + new string('b', 64);
        var extras = new (string Key, string? Value)[]
        {
            ("CredProx:Callers:app-a:Keys:0:KeyId", "k-f4"),
            ("CredProx:Callers:app-a:Keys:0:KeyHash", keyHash),
            ("CredProx:Callers:app-a:Operations:0:Route", "r1"),
            ("CredProx:Callers:app-a:Operations:0:Methods:0", "GET"),
            ("CredProx:CallerToken:Authority", "https://authority-f4.sentinel.example"),
            ("CredProx:CallerToken:Audience", "audience-f4-sentinel"),
        };
        var configuration = Config(extras);
        using var services = BuildServices(
            configuration,
            mutate: e => { foreach (var (key, value) in extras) e[key] = value; },
            mutateServices: s =>
            {
                s.AddCredProxCallerAuthentication(Config(extras));
                s.AddCredProxCallerTokenAuthentication(Config(extras));
            });
        var validator = Validator(
            services,
            configuration,
            new ProxySpec([new RouteConfig { RouteId = "r1" }]));

        await validator.StartAsync(default);

        var line = Assert.Single(AdmissionLines());
        Assert.Equal("CredProx caller admission mechanisms live at startup: caller keys, caller tokens.", line.Message);
        Assert.DoesNotContain(_logger.Entries, e =>
            e.Message.Contains("authority-f4", StringComparison.Ordinal)
            || e.Message.Contains("audience-f4-sentinel", StringComparison.Ordinal)
            || e.Message.Contains(keyHash, StringComparison.Ordinal));
    }

    // ---- F-5: a secret source not backed by configuration gets one Information line
    // naming which hold parts still apply (the non-configuration-root line's shape);
    // a configuration-backed host gets no such line — the announcement is per shape,
    // not noise on every start. ----

    private sealed class ManualSecretSource : ISecretSource
    {
        public string Scheme => "secret";

        public ValueTask<string?> GetSecretAsync(string name, CancellationToken cancellationToken)
            => ValueTask.FromResult<string?>(name == "contoso-key" ? "value" : null);

        public Microsoft.Extensions.Primitives.IChangeToken GetChangeToken()
            => new Microsoft.Extensions.Primitives.CancellationChangeToken(new CancellationTokenSource().Token);
    }

    private List<(LogLevel Level, string Message)> SecretSourceLines() => _logger.Entries
        .Where(e => e.Level == LogLevel.Information
            && e.Message.Contains("secret source", StringComparison.Ordinal))
        .ToList();

    [Fact]
    public async Task NonConfigSecretSource_OneInformationLineNamesSourceAndInactiveHold()
    {
        // Replaced from the old wording (slice-7 Tier B): the previous text claimed the
        // registry and route-table parts stay active with a replaced source. Nothing
        // can — the completeness tracker exists only inside the configuration-backed
        // source, so a replaced host leaves no tracker anywhere. One line, named and true.
        var configuration = Config();
        using var services = BuildServices(
            configuration,
            mutateServices: s => s.AddSingleton<ISecretSource, ManualSecretSource>());
        var validator = Validator(
            services,
            configuration,
            new ProxySpec([new RouteConfig { RouteId = "r1" }]));

        await validator.StartAsync(default);

        var line = Assert.Single(SecretSourceLines());
        Assert.Equal(
            $"CredProx completeness hold: the secret source {typeof(ManualSecretSource).FullName} "
            + "is not backed by configuration, so no completeness tracker exists on this host "
            + "and the completeness hold is inactive: registry rebinds and route-table rebuilds "
            + "against the configuration files are not held when a watched file fails to load, "
            + "and the credential, destination and connection registries rebind only "
            + "when that source's own change token fires (the caller and kill-switch registries "
            + "also follow configuration reloads).",
            line.Message);
    }

    [Fact]
    public async Task ConfigBackedSecretSource_GetsNoSecretSourceLine()
    {
        var configuration = Config();
        using var services = BuildServices(configuration);
        var validator = Validator(
            services,
            configuration,
            new ProxySpec([new RouteConfig { RouteId = "r1" }]));

        await validator.StartAsync(default);

        Assert.Empty(SecretSourceLines());
    }

    [Fact]
    public async Task CallerAdmissionLine_KeysOnly_OmitsCallerTokens()
    {
        var extras = new (string Key, string? Value)[]
        {
            ("CredProx:Callers:app-a:Keys:0:KeyId", "k1"),
            ("CredProx:Callers:app-a:Keys:0:KeyHash", "sha256:" + new string('a', 64)),
            ("CredProx:Callers:app-a:Operations:0:Route", "r1"),
            ("CredProx:Callers:app-a:Operations:0:Methods:0", "GET"),
        };
        var configuration = Config(extras);
        using var services = BuildServices(
            configuration,
            mutate: e => { foreach (var (key, value) in extras) e[key] = value; },
            mutateServices: s => s.AddCredProxCallerAuthentication(Config(extras)));
        var validator = Validator(
            services,
            configuration,
            new ProxySpec([new RouteConfig { RouteId = "r1" }]));

        await validator.StartAsync(default);

        var line = Assert.Single(AdmissionLines());
        Assert.Equal("CredProx caller admission mechanisms live at startup: caller keys.", line.Message);
    }

    [Fact]
    public async Task CallerAdmissionLine_NothingRegistered_SaysNone()
    {
        var configuration = Config();
        using var services = BuildServices(configuration);
        var validator = Validator(services, configuration);

        await validator.StartAsync(default);

        var line = Assert.Single(AdmissionLines());
        Assert.Equal("CredProx caller admission mechanisms live at startup: none.", line.Message);
    }

    [Fact]
    public async Task CallerAdmissionLine_ThirdPartyAuthenticator_IsNamedByType()
    {
        var configuration = Config();
        using var services = BuildServices(
            configuration,
            mutateServices: s => s.AddSingleton<ICallerAuthenticator>(new F4StubAuthenticator()));
        var validator = Validator(services, configuration);

        await validator.StartAsync(default);

        var line = Assert.Single(AdmissionLines());
        Assert.Contains("F4StubAuthenticator", line.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("caller keys", line.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("caller tokens", line.Message, StringComparison.Ordinal);
    }
}

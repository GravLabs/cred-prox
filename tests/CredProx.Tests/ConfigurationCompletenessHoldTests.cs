using System.Linq;
using System.Runtime.CompilerServices;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The configuration completeness hold (lead ruling 2026-11-27 18:03Z with its additions):
/// while a watched JSON file is incomplete - its last load failed, its data cleared - CredProx
/// holds every registry rebind and freezes the secret snapshot, so one bad save followed by an
/// unrelated provider reload (the d6 lever-2 + Key Vault tick shape the witness cell recorded)
/// cannot gut a running fleet. A file counts as complete again only when its OWN reload token
/// has changed since the failure, checked lazily at each root change so callback order proves
/// nothing. The observer chains onto each <see cref="FileConfigurationSource.OnLoadException"/>
/// keeping any host handler and never setting Ignore; the walk happens when the registries are
/// first built and re-runs on every root change, attaching each observer once, so a host that
/// adds a JSON source after AddCredProx (WebApplicationBuilder's ConfigurationManager shape) is
/// covered. Non-file providers are out of scope: the Key Vault provider keeps its data on a
/// failed poll (d5), so it can never be incomplete in this sense.
/// RED before / GREEN after where they apply; the parse-OK-invalid-save guard (generalized 4b,
/// ruling 17:46Z) is expected GREEN throughout.
/// </summary>
public sealed class ConfigurationCompletenessHoldTests : IDisposable
{
    private const string Truncated = "{\"CredProx\":{\"Credentials\":{\"contoso\"";

    private readonly string _dir = Path.Combine(
        Path.GetTempPath(), "credprox-completeness-" + Guid.NewGuid().ToString("N"));

    public ConfigurationCompletenessHoldTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException)
        {
            // A watcher can still hold the directory right after a test; the OS temp dir
            // collects it. Never fail a green run over cleanup.
        }
    }

    private string PathFor([CallerMemberName] string tag = "cfg") => Path.Combine(_dir, tag + ".json");

    private static string GoodJson(params (string Cred, string SecretRef, string Value)[] creds)
    {
        var credentials = string.Join(",", creds.Select(c =>
            $"\"{c.Cred}\":{{\"Type\":\"StaticKey\",\"Secret\":\"secret:{c.SecretRef}\",\"Name\":\"X-{c.Cred}\"}}"));
        var secrets = string.Join(",", creds.Select(c => $"\"{c.SecretRef}\":\"{c.Value}\""));
        return $"{{\"CredProx\":{{\"Credentials\":{{{credentials}}},\"Secrets\":{{{secrets}}}}}}}";
    }

    /// <summary>
    /// Writes atomically (temp file + rename) so the watcher sees exactly one change event
    /// carrying exactly the final content - the pattern ConfigLoadFailureRecipeTests proved.
    /// </summary>
    private static void WriteAtomically(string path, string content)
    {
        var temp = path + ".pending";
        File.WriteAllText(temp, content);
        File.Move(temp, path, overwrite: true);
    }

    private static ServiceProvider BuildServices(IConfiguration config, CapturingLoggerFactory logs)
    {
        var services = new ServiceCollection();
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(config);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxCredentials(config);
        services.AddSingleton<ILoggerFactory>(logs);
        return services.BuildServiceProvider();
    }

    private static ReloadableMemoryConfigurationProvider Probe(IConfigurationRoot config) =>
        config.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single();

    private static ConfigurationRoot BuildFileConfig(
        string jsonPath, ReloadableMemoryConfigurationSource probeSource) =>
        (ConfigurationRoot)new ConfigurationBuilder()
            .AddJsonFile(jsonPath, optional: false, reloadOnChange: true)
            .Add(probeSource)
            .Build();

    private static ReloadableMemoryConfigurationSource ProbeSource() =>
        new(new Dictionary<string, string?> { ["Probe:Tick"] = "0" });

    private static async Task WaitUntil(Func<bool> condition, string because)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(15);
        while (DateTime.UtcNow < deadline)
        {
            if (condition())
            {
                return;
            }

            await Task.Delay(50);
        }

        throw new TimeoutException($"Timed out waiting for: {because}");
    }

    private static bool IsHoldWarning((string Category, LogLevel Level, string Message) e) =>
        e.Level == LogLevel.Warning && e.Message.Contains("Configuration is incomplete", StringComparison.Ordinal);

    private static bool IsLoadError((string Category, LogLevel Level, string Message) e) =>
        e.Level == LogLevel.Error && e.Message.Contains("failed to load", StringComparison.Ordinal);

    private static bool IsRecovery((string Category, LogLevel Level, string Message) e) =>
        e.Message.Contains("loaded cleanly again", StringComparison.Ordinal);

    // Ruling case 1 + the witness shape: the file broke silently, then another provider's
    // reload fires the root token. Today (m56 evidence set, log s4b-u8b-focus2) that rebinds
    // a gutted registry with no signal; with the hold it changes nothing.
    [Fact]
    public async Task BrokenFile_OtherProviderReload_HoldsRebind_KeepsRegistryAndSecrets()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = BuildFileConfig(path, ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;
        Assert.Contains("contoso", registry1.Names);

        WriteAtomically(path, Truncated);
        await WaitUntil(
            () => config["CredProx:Secrets:contoso-key"] is null,
            "the truncated save to clear the file provider's data");

        Probe(config).Reload(); // the unrelated reload that, today, guts everything
        Probe(config).Reload(); // twice: the held Warning must still be a single line

        Assert.Same(registry1, registry.Current);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Contains(logs.Entries, IsLoadError);
        Assert.Equal(1, logs.Entries.Count(IsHoldWarning));
        Assert.DoesNotContain(logs.Entries,
            e => e.Message.Contains("rebound after a configuration change", StringComparison.Ordinal));
    }

    // Ruling case 2: the same file is saved good again - its own reload token changed - so the
    // hold ends with one Information line and exactly one rebind.
    [Fact]
    public async Task BrokenFile_ThenGoodSave_RecoversOnceAndRebindsOnce()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = BuildFileConfig(path, ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        WriteAtomically(path, Truncated);
        await WaitUntil(() => config["CredProx:Secrets:contoso-key"] is null, "data cleared");
        Probe(config).Reload();
        Assert.Same(registry1, registry.Current);
        Assert.Equal(1, logs.Entries.Count(IsHoldWarning));

        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v2")));
        await WaitUntil(() => config["CredProx:Secrets:contoso-key"] == "v2", "the good save to land");
        await WaitUntil(() => !ReferenceEquals(registry1, registry.Current), "the recovery rebind");

        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Single(logs.Entries, IsRecovery);
        Assert.Single(logs.Entries,
            e => e.Message.Contains("rebound after a configuration change", StringComparison.Ordinal));
    }

    // Ruling case 3: two files broken - recovery is per provider, and no rebind happens until
    // the LAST one is complete again.
    [Fact]
    public async Task TwoFilesBroken_RecoversOneAtATime_NoRebindUntilBothComplete()
    {
        var pathA = PathFor("a");
        var pathB = PathFor("b");
        WriteAtomically(pathA, GoodJson(("contoso", "contoso-key", "v1")));
        WriteAtomically(pathB, GoodJson(("fabrikam", "fabrikam-key", "v1")));
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .AddJsonFile(pathA, optional: false, reloadOnChange: true)
            .AddJsonFile(pathB, optional: false, reloadOnChange: true)
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;
        Assert.Contains("contoso", registry1.Names);
        Assert.Contains("fabrikam", registry1.Names);

        WriteAtomically(pathA, Truncated);
        WriteAtomically(pathB, Truncated);
        await WaitUntil(
            () => config["CredProx:Secrets:contoso-key"] is null
                && config["CredProx:Secrets:fabrikam-key"] is null,
            "both truncated saves to clear their providers' data");
        Probe(config).Reload();
        Assert.Same(registry1, registry.Current);

        // A alone recovers: still incomplete overall, so still no rebind.
        WriteAtomically(pathA, GoodJson(("contoso", "contoso-key", "v2")));
        await WaitUntil(() => config["CredProx:Secrets:contoso-key"] == "v2", "file A to reload cleanly");
        await Task.Delay(200); // a rebind, if it were coming, fires synchronously on this token
        Assert.Same(registry1, registry.Current);
        Assert.Equal(0, logs.Entries.Count(IsRecovery));

        // B joins it: exactly one recovery line, one rebind, new values resolvable.
        WriteAtomically(pathB, GoodJson(("fabrikam", "fabrikam-key", "v2")));
        await WaitUntil(() => config["CredProx:Secrets:fabrikam-key"] == "v2", "file B to reload cleanly");
        await WaitUntil(() => !ReferenceEquals(registry1, registry.Current), "the recovery rebind");

        Assert.Contains("fabrikam", registry.Current.Names);
        Assert.Equal("v2", await secrets.GetSecretAsync("fabrikam-key", default));
        Assert.Single(logs.Entries, IsRecovery);
    }

    // Addition (1)+(ruling 1): a host that set OnLoadException itself keeps its handler -
    // CredProx chains, it does not replace - and the hold still engages.
    [Fact]
    public async Task HostSetOnLoadExceptionHandler_IsStillCalled_AndHoldEngages()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var builder = new ConfigurationBuilder()
            .AddJsonFile(path, optional: false, reloadOnChange: true)
            .Add(ProbeSource());
        var hostRan = false;
        foreach (var source in builder.Sources.OfType<FileConfigurationSource>())
        {
            source.OnLoadException = _ => hostRan = true; // the host's own handler, set before build
        }

        using var config = (ConfigurationRoot)builder.Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        WriteAtomically(path, Truncated);
        await WaitUntil(() => hostRan && config["CredProx:Secrets:contoso-key"] is null,
            "the host handler to run and the data to clear");
        Probe(config).Reload();

        Assert.True(hostRan);
        Assert.Same(registry1, registry.Current);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
    }

    // Ruling 4 (17:46Z) guard: a save that PARSES but fails to rebind is NOT the incomplete
    // shape - the load completed, so the snapshot advances and the existing failed-rebind path
    // runs. Expected GREEN before and after.
    [Fact]
    public async Task ParseOkInvalidSave_StillTakesTheExistingFailedRebindPath()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = BuildFileConfig(path, ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        WriteAtomically(path,
            "{\"CredProx\":{\"Credentials\":{\"contoso\":{\"Type\":\"StaticKey\",\"Secret\":\"secret:contoso-key\",\"Name\":\"X-Contoso\"},\"bad\":{\"Type\":\"NoSuchType\",\"Name\":\"X-Bad\"}},\"Secrets\":{\"contoso-key\":\"v2\"}}}");
        await WaitUntil(
            () => logs.Entries.Any(e => e.Level == LogLevel.Error
                && e.Message.Contains("failed to rebind", StringComparison.Ordinal)),
            "the failed-rebind line");

        Assert.Same(registry1, registry.Current);
        Assert.False(registry1.TryGet("bad", out _));
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default)); // generalized 4b
        Assert.Equal(0, logs.Entries.Count(IsHoldWarning));
    }

    // Ruling 4 order-independence + addition to condition 1: the outcome must not depend on
    // whether CredProx's registrations run before or after another watcher on the same token.
    [Fact]
    public async Task OrderIndependence_HoldsWhetherTheProbeWatcherRegistersFirstOrLast()
    {
        await RunOrderCase(registerFirst: true);
        await RunOrderCase(registerFirst: false);
    }

    /// <summary>
    /// ChangeToken callbacks run LIFO: registered BEFORE the graph means this probe callback
    /// reads AFTER every CredProx callback has run; registered AFTER means it reads before them.
    /// Either way the probe must observe the held state - the registry kept, the secret still
    /// resolving - never an intermediate or gutted one.
    /// </summary>
    private async Task RunOrderCase(bool registerFirst)
    {
        var path = PathFor(registerFirst ? "first" : "last");
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = BuildFileConfig(path, ProbeSource());
        var logs = new CapturingLoggerFactory();

        CredentialRegistryProvider? probeRegistry = null;
        ISecretSource? probeSecrets = null;
        CredentialRegistry? seenRegistry = null;
        string? seenSecret = null;
        void ProbeCallback()
        {
            if (probeSecrets is null)
            {
                return; // fires on the earlier good-save reload before the graph exists
            }

            seenRegistry = probeRegistry!.Current;
            seenSecret = probeSecrets.GetSecretAsync("contoso-key", default).Result;
        }

        using IDisposable? early = registerFirst
            ? ChangeToken.OnChange(config.GetReloadToken, ProbeCallback)
            : null;
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        probeRegistry = registry;
        probeSecrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;
        using IDisposable? late = registerFirst
            ? null
            : ChangeToken.OnChange(config.GetReloadToken, ProbeCallback);

        WriteAtomically(path, Truncated);
        await WaitUntil(() => config["CredProx:Secrets:contoso-key"] is null, "data cleared");
        Probe(config).Reload();

        Assert.Same(registry1, seenRegistry);
        Assert.Equal("v1", seenSecret);
    }

    // Addition (2): the walk recurses through ChainedConfigurationProvider, so a host that
    // composes roots with AddConfiguration is covered by the hold.
    [Fact]
    public async Task ChainedRootFile_BrokenPlusOtherReload_Holds()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var inner = (ConfigurationRoot)new ConfigurationBuilder()
            .AddJsonFile(path, optional: false, reloadOnChange: true)
            .Build();
        using var outer = (ConfigurationRoot)new ConfigurationBuilder()
            .AddConfiguration(inner)
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(outer, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        WriteAtomically(path, Truncated);
        await WaitUntil(() => outer["CredProx:Secrets:contoso-key"] is null, "the inner file's data to clear");
        Probe(outer).Reload();

        Assert.Same(registry1, registry.Current);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Contains(logs.Entries, IsLoadError);
    }

    // Addition (3): a JSON source added AFTER AddCredProx - the WebApplicationBuilder
    // ConfigurationManager shape - is picked up by the re-walk on the next root change.
    [Fact]
    public async Task FileAddedAfterRegistration_IsPickedUpByTheRewalk_AndHolds()
    {
        var mem = new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
        {
            ["CredProx:Credentials:contoso:Type"] = "StaticKey",
            ["CredProx:Credentials:contoso:Secret"] = "secret:contoso-key",
            ["CredProx:Credentials:contoso:Name"] = "X-Contoso",
            ["CredProx:Secrets:contoso-key"] = "v1",
            ["Probe:Tick"] = "0",
        });
        using var config = new ConfigurationManager();
        ((IConfigurationBuilder)config).Add(mem); // explicit interface shape: ConfigurationManager
        // is added-to through the builder extension, like a WebApplicationBuilder.Configuration
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();

        // The host adds a JSON source after AddCredProx ran; a root change first lets the
        // re-walk attach the observer (and the registry legitimately picks fabrikam up).
        var late = PathFor("late");
        WriteAtomically(late, GoodJson(("fabrikam", "fabrikam-key", "v-fab")));
        config.AddJsonFile(late, optional: false, reloadOnChange: true);
        Probe(config).Reload();
        await WaitUntil(
            () => registry.Current.Names.Contains("fabrikam", StringComparer.OrdinalIgnoreCase)
                && config["CredProx:Secrets:fabrikam-key"] == "v-fab",
            "the late provider to bind in");
        var registry2 = registry.Current;

        WriteAtomically(late, Truncated);
        await WaitUntil(() => config["CredProx:Secrets:fabrikam-key"] is null, "the late file's data to clear");
        Probe(config).Reload();

        Assert.Contains("fabrikam", registry.Current.Names);
        Assert.Same(registry2, registry.Current);
        Assert.Equal("v-fab", await secrets.GetSecretAsync("fabrikam-key", default));
    }

    // Addition (1): a configuration that is not a root cannot be walked - the hold is
    // inactive, and that must be visible, not silent.
    [Fact]
    public void NonRootConfiguration_HoldIsInactive_AndSaysSoOnce()
    {
        var inner = new ConfigurationBuilder().Add(new ReloadableMemoryConfigurationSource(
            new Dictionary<string, string?>
            {
                ["CredProx:Credentials:contoso:Type"] = "StaticKey",
                ["CredProx:Credentials:contoso:Secret"] = "secret:contoso-key",
                ["CredProx:Credentials:contoso:Name"] = "X-Contoso",
                ["CredProx:Secrets:contoso-key"] = "v1",
            })).Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(new NonRootConfiguration(inner), logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();

        Assert.Contains("contoso", registry.Current.Names); // everything still works
        Assert.Single(logs.Entries,
            e => e.Level == LogLevel.Information
                && e.Message.Contains("completeness hold is inactive", StringComparison.Ordinal));
    }

    /// <summary>An IConfiguration that is deliberately not an IConfigurationRoot.</summary>
    private sealed class NonRootConfiguration(IConfigurationRoot inner) : IConfiguration
    {
        public string? this[string key]
        {
            get => inner[key];
            set => inner[key] = value;
        }

        public IEnumerable<IConfigurationSection> GetChildren() => inner.GetChildren();

        public IChangeToken GetReloadToken() => inner.GetReloadToken();

        public IConfigurationSection GetSection(string key) => inner.GetSection(key);
    }
}

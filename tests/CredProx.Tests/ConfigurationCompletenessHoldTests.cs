using System.Linq;
using System.Runtime.CompilerServices;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Json;
using Microsoft.Extensions.Configuration.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The configuration completeness hold:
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
/// is expected GREEN throughout.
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

    // The provider clears its data BEFORE it raises OnLoadException, so "data cleared" alone
    // can be observed ahead of CredProx's Error line; tests that assert the episode's log
    // lines wait for the failures to be recorded too.
    private static int LoadErrorCount(CapturingLoggerFactory logs)
    {
        lock (logs.Entries)
        {
            return logs.Entries.Count(IsLoadError);
        }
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
            () => config["CredProx:Secrets:contoso-key"] is null && LoadErrorCount(logs) == 1,
            "the truncated save to clear the file provider's data and be recorded");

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
        await WaitUntil(
            () => config["CredProx:Secrets:contoso-key"] is null && LoadErrorCount(logs) == 1,
            "data cleared and the failure recorded");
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
                && config["CredProx:Secrets:fabrikam-key"] is null
                && LoadErrorCount(logs) == 2,
            "both truncated saves to clear their providers' data and be recorded");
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

    // Addition (1)+: a host that set OnLoadException itself keeps its handler -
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

    // Ruling 4 guard: a save that PARSES but fails to rebind is NOT the incomplete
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
        await WaitUntil(
            () => outer["CredProx:Secrets:contoso-key"] is null && LoadErrorCount(logs) == 1,
            "the inner file's data to clear and the failure to be recorded");
        Probe(outer).Reload();

        Assert.Same(registry1, registry.Current);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Contains(logs.Entries, IsLoadError);
    }

    // The failed-load window: FileConfigurationProvider clears its data BEFORE it raises
    // OnLoadException, so a root reload landing between the two used to find no recorded
    // failure and rebind the gutted configuration. The host's own handler runs inside that
    // window (before CredProx's observer), which pins the reload there deterministically.
    [Fact]
    public async Task OtherReload_BetweenDataClearAndLoadErrorCallback_Holds()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        ReloadableMemoryConfigurationProvider? probe = null;
        var fired = 0;
        var logs = new CapturingLoggerFactory();
        var warningsInWindow = -1;
        using var inner = (ConfigurationRoot)new ConfigurationBuilder()
            .AddJsonFile(source =>
            {
                source.Path = path;
                source.Optional = false;
                source.ReloadOnChange = true;
                source.ResolveFileProvider();
                source.OnLoadException = _ =>
                {
                    if (Interlocked.Exchange(ref fired, 1) == 0)
                    {
                        probe!.Reload();
                        lock (logs.Entries)
                        {
                            // The hold engaged on the empty-data signal alone; it is announced
                            // like any other episode, not silently.
                            warningsInWindow = logs.Entries.Count(IsHoldWarning);
                        }
                    }
                };
            })
            .Build();
        using var outer = (ConfigurationRoot)new ConfigurationBuilder()
            .AddConfiguration(inner)
            .Add(ProbeSource())
            .Build();
        probe = Probe(outer);
        using var services = BuildServices(outer, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        WriteAtomically(path, Truncated);
        await WaitUntil(() => LoadErrorCount(logs) == 1, "the load failure to be recorded");

        Assert.Equal(1, Volatile.Read(ref fired));
        Assert.Equal(1, warningsInWindow);
        Assert.Same(registry1, registry.Current);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));

        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v2")));
        await WaitUntil(() => !ReferenceEquals(registry1, registry.Current), "the recovery rebind");
        Assert.Single(logs.Entries, IsRecovery);
        Assert.Equal(1, logs.Entries.Count(IsHoldWarning));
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

    // A required (optional: false) file deleted at runtime: .NET reloads it as empty and fires
    // a normal reload with no load error, so without a missing-file check the deletion itself
    // rebinds everything without the file's entries.
    [Fact]
    public async Task RequiredFileDeleted_Holds()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = BuildFileConfig(path, ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        File.Delete(path);
        await WaitUntil(() => config["CredProx:Secrets:contoso-key"] is null, "the deletion to reload");
        Probe(config).Reload();

        Assert.Same(registry1, registry.Current);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
    }

    [Fact]
    public async Task RequiredFileDeleted_ThenRestored_Releases()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = BuildFileConfig(path, ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        File.Delete(path);
        await WaitUntil(() => config["CredProx:Secrets:contoso-key"] is null, "the deletion to reload");
        Probe(config).Reload();
        Assert.Same(registry1, registry.Current);
        Assert.Equal(1, logs.Entries.Count(IsHoldWarning));
        Assert.Single(logs.Entries, e => e.Level == LogLevel.Error
            && e.Message.Contains("is required but missing", StringComparison.Ordinal)
            && e.Message.Contains(Path.GetFileName(path), StringComparison.Ordinal));

        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v2")));
        await WaitUntil(() => !ReferenceEquals(registry1, registry.Current), "the rebind after the file returns");

        Assert.Contains("contoso", registry.Current.Names);
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Single(logs.Entries, IsRecovery);
        Assert.Equal(1, logs.Entries.Count(IsHoldWarning));
    }

    // A required file that never reloads keeps the data it loaded at startup: its file missing
    // from disk (a deploy recopying it) must not hold the reloads of every other source.
    [Fact]
    public async Task RequiredNonReloadingFileDeleted_OtherSourceReloads_NoHold()
    {
        var fixedPath = PathFor("fixed");
        var livePath = PathFor("live");
        WriteAtomically(fixedPath, GoodJson(("contoso", "contoso-key", "v1")));
        WriteAtomically(livePath, GoodJson(("fabrikam", "fabrikam-key", "v1")));
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .AddJsonFile(fixedPath, optional: false, reloadOnChange: false)
            .AddJsonFile(livePath, optional: false, reloadOnChange: true)
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        File.Delete(fixedPath);
        WriteAtomically(livePath, GoodJson(("fabrikam", "fabrikam-key", "v2")));
        await WaitUntil(() => !ReferenceEquals(registry1, registry.Current), "the other source's change to rebind");

        Assert.Contains("contoso", registry.Current.Names);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Equal("v2", await secrets.GetSecretAsync("fabrikam-key", default));
        Assert.Equal(0, logs.Entries.Count(IsHoldWarning));
        Assert.Equal(0, logs.Entries.Count(IsRecovery));
    }

    [Fact]
    public async Task OptionalFileDeleted_StillRebinds()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .AddInMemoryCollection(FabrikamData)
            .AddJsonFile(path, optional: true, reloadOnChange: true)
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        Assert.Contains("contoso", registry.Current.Names);

        File.Delete(path);
        await WaitUntil(
            () => !registry.Current.Names.Contains("contoso", StringComparer.OrdinalIgnoreCase),
            "the deletion of an optional file to rebind");

        Assert.Contains("fabrikam", registry.Current.Names);
        Assert.Equal(0, LoadErrorCount(logs));
    }

    // A ConfigurationManager whose source list is edited disposes every provider and builds new
    // ones over the same sources. The hold must follow the NEW provider: a failure recorded
    // against a disposed provider, whose token never changes again, would hold forever.
    [Fact]
    public async Task ConfigurationManagerSourcesRebuilt_ThenFileBreaksAndRecovers_Releases()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = new ConfigurationManager();
        IConfigurationBuilder builder = config;
        builder.Add(new MemoryConfigurationSource { InitialData = FabrikamData });
        var extra = new MemoryConfigurationSource { InitialData = new Dictionary<string, string?> { ["Extra"] = "x" } };
        builder.Add(extra);
        config.AddJsonFile(path, optional: false, reloadOnChange: true);
        builder.Add(ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        Assert.Contains("contoso", registry.Current.Names);

        builder.Sources.Remove(extra); // rebuilds every provider
        var registry2 = registry.Current;
        Assert.Contains("contoso", registry2.Names);

        WriteAtomically(path, Truncated);
        await WaitUntil(
            () => config["CredProx:Secrets:contoso-key"] is null && LoadErrorCount(logs) == 1,
            "the failure on the rebuilt provider to be recorded");
        Probe(config).Reload();
        Assert.Same(registry2, registry.Current);

        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v2")));
        await WaitUntil(() => !ReferenceEquals(registry2, registry.Current), "the recovery rebind");

        Assert.Contains("contoso", registry.Current.Names);
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
    }

    [Fact]
    public async Task ConfigurationManagerBrokenSourceRemoved_Releases()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = new ConfigurationManager();
        IConfigurationBuilder builder = config;
        builder.Add(new MemoryConfigurationSource { InitialData = FabrikamData });
        config.AddJsonFile(path, optional: false, reloadOnChange: true);
        builder.Add(ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var registry1 = registry.Current;

        WriteAtomically(path, Truncated);
        await WaitUntil(() => LoadErrorCount(logs) == 1, "the failure to be recorded");
        Probe(config).Reload();
        Assert.Same(registry1, registry.Current);

        // The host drops the broken file altogether: nothing is incomplete any more.
        var json = builder.Sources.OfType<FileConfigurationSource>().Single();
        builder.Sources.Remove(json);

        Assert.NotSame(registry1, registry.Current);
        Assert.DoesNotContain("contoso", registry.Current.Names);
        Assert.Contains("fabrikam", registry.Current.Names);
    }

    // The data-presence probe reads a provider's dictionary with no lock; a runtime write
    // through the root mutates it in place, and enumeration then throws "Collection was
    // modified". The instrumented provider throws exactly that from its read paths.
    [Fact]
    public void DataProbe_CollectionModified_DoesNotThrowIntoTheHold()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var json = new InstrumentedJsonSource { Path = path, Optional = false, ReloadOnChange = true };
        json.ResolveFileProvider();
        using var config = (ConfigurationRoot)new ConfigurationBuilder().Add(json).Add(ProbeSource()).Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var completeness = ((IConfigurationBackedSecretSource)services.GetRequiredService<ISecretSource>()).Completeness;
        Assert.False(completeness.ShouldHold());

        json.Provider!.ThrowCollectionModified = true;

        Assert.False(completeness.ShouldHold());
    }

    // No false hold: a file saved empty on purpose is a clean load (its token changes), so the
    // removal applies like any other change.
    [Fact]
    public async Task FileLegitimatelyEmptied_StillRebinds()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .AddInMemoryCollection(FabrikamData)
            .AddJsonFile(path, optional: false, reloadOnChange: true)
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        Assert.Contains("contoso", registry.Current.Names);

        WriteAtomically(path, "{}");
        await WaitUntil(
            () => !registry.Current.Names.Contains("contoso", StringComparer.OrdinalIgnoreCase),
            "the emptied file to rebind");

        Assert.Contains("fabrikam", registry.Current.Names);
        Assert.Equal(0, LoadErrorCount(logs));
        Assert.Equal(logs.Entries.Count(IsHoldWarning), logs.Entries.Count(IsRecovery));
    }

    // Ignore = true stops the crash, not the hold: the provider cleared the file's data and
    // completes the reload over it, so CredProx records the failure and keeps serving the last
    // good configuration. The reload Ignore lets through is not a recovery; the next clean
    // load is.
    [Fact]
    public async Task HostIgnoresTheFailure_StillHolds_ReleasesOnRecovery()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var builder = new ConfigurationBuilder()
            .AddInMemoryCollection(FabrikamData)
            .AddJsonFile(path, optional: false, reloadOnChange: true)
            .Add(ProbeSource());
        foreach (var source in builder.Sources.OfType<FileConfigurationSource>())
        {
            source.OnLoadException = context => context.Ignore = true;
        }

        using var config = (ConfigurationRoot)builder.Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var completeness = ((IConfigurationBackedSecretSource)services.GetRequiredService<ISecretSource>()).Completeness;
        var registry1 = registry.Current;

        WriteAtomically(path, Truncated);
        await WaitUntil(
            () => config["CredProx:Secrets:contoso-key"] is null && LoadErrorCount(logs) == 1,
            "the ignored failure to be recorded");
        Probe(config).Reload();

        Assert.True(completeness.ShouldHold());
        Assert.Same(registry1, registry.Current);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));

        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v2")));
        await WaitUntil(() => !ReferenceEquals(registry1, registry.Current), "the recovery rebind");

        Assert.False(completeness.ShouldHold());
        Assert.Contains("contoso", registry.Current.Names);
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Single(logs.Entries, IsRecovery);
    }

    // A host that replaces OnLoadException after CredProx armed is chained onto again at the
    // next re-walk: the host's new handler runs, and the failure is still recorded.
    [Fact]
    public async Task HostReplacesTheHandlerAfterArming_IsRewrapped()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = BuildFileConfig(path, ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();

        var hostRan = false;
        var source = config.Providers.OfType<FileConfigurationProvider>().Single().Source;
        source.OnLoadException = _ => hostRan = true; // replaces CredProx's wrapper outright
        Probe(config).Reload(); // any root change re-walks
        var registry1 = registry.Current;

        WriteAtomically(path, Truncated);
        await WaitUntil(() => hostRan && LoadErrorCount(logs) == 1, "the host handler and the recorded failure");
        Probe(config).Reload();

        Assert.Same(registry1, registry.Current);
    }

    [Fact]
    public async Task SecondFailureAfterRecovery_HoldsAgain()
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
        await WaitUntil(() => LoadErrorCount(logs) == 1, "the first failure to be recorded");
        Probe(config).Reload();
        Assert.Same(registry1, registry.Current);

        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v2")));
        await WaitUntil(() => !ReferenceEquals(registry1, registry.Current), "the recovery rebind");
        var registry2 = registry.Current;

        WriteAtomically(path, Truncated);
        await WaitUntil(() => LoadErrorCount(logs) == 2, "the second failure to be recorded");
        Probe(config).Reload();

        Assert.Same(registry2, registry.Current);
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Equal(2, logs.Entries.Count(IsHoldWarning));
        Assert.Single(logs.Entries, IsRecovery);
    }

    // The hold check runs on every rebind and capture; enumerating a provider's keys builds
    // and sorts all of them. Presence is one remembered-key lookup instead.
    [Fact]
    public void HoldCheck_DoesNotEnumerateTheProvidersKeys()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var json = new InstrumentedJsonSource { Path = path, Optional = false, ReloadOnChange = true };
        json.ResolveFileProvider();
        using var config = (ConfigurationRoot)new ConfigurationBuilder().Add(json).Add(ProbeSource()).Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var completeness = ((IConfigurationBackedSecretSource)services.GetRequiredService<ISecretSource>()).Completeness;
        Assert.False(completeness.ShouldHold());

        var before = json.Provider!.ChildKeyCalls;
        for (var i = 0; i < 10; i++)
        {
            Assert.False(completeness.ShouldHold());
        }

        Assert.Equal(before, json.Provider.ChildKeyCalls);
    }

    // While held, every secret read recaptures and so asks the hold; the held answer is reused
    // until something that can release it happens, instead of re-walking and re-probing every
    // provider per request.
    [Fact]
    public async Task HeldEpisode_SecretReads_DoNotReEvaluateTheHold()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var json = new InstrumentedJsonSource { Path = path, Optional = false, ReloadOnChange = true };
        json.ResolveFileProvider();
        using var config = (ConfigurationRoot)new ConfigurationBuilder().Add(json).Add(ProbeSource()).Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var secrets = services.GetRequiredService<ISecretSource>();

        WriteAtomically(path, Truncated);
        await WaitUntil(() => LoadErrorCount(logs) == 1, "the failure to be recorded");
        Probe(config).Reload(); // the snapshot's token fires: from here every read recaptures
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));

        var before = json.Provider!.TryGetCalls;
        for (var i = 0; i < 10; i++)
        {
            Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
        }

        Assert.Equal(before, json.Provider.TryGetCalls);

        // The cache never outlives a release: the clean save recovers as before.
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v2")));
        await WaitUntil(() => config["CredProx:Secrets:contoso-key"] == "v2", "the clean save");
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
    }

    // A custom file provider whose reads throw something else entirely: still data present,
    // never a new hold and never an exception out of the hold check.
    [Fact]
    public void DataProbe_AnyNonFatalProviderException_ReadsAsDataPresent()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var json = new InstrumentedJsonSource { Path = path, Optional = false, ReloadOnChange = true };
        json.ResolveFileProvider();
        using var config = (ConfigurationRoot)new ConfigurationBuilder().Add(json).Add(ProbeSource()).Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var completeness = ((IConfigurationBackedSecretSource)services.GetRequiredService<ISecretSource>()).Completeness;
        Assert.False(completeness.ShouldHold());

        json.Provider!.ThrowOnRead = new FormatException("a custom provider's own failure");

        Assert.False(completeness.ShouldHold());
        Assert.Equal(0, logs.Entries.Count(IsHoldWarning));
    }

    private sealed class InstrumentedJsonSource : JsonConfigurationSource
    {
        public InstrumentedJsonProvider? Provider { get; private set; }

        public override IConfigurationProvider Build(IConfigurationBuilder builder)
        {
            EnsureDefaults(builder);
            return Provider = new InstrumentedJsonProvider(this);
        }
    }

    private sealed class InstrumentedJsonProvider(JsonConfigurationSource source) : JsonConfigurationProvider(source)
    {
        public bool ThrowCollectionModified { get; set; }

        public Exception? ThrowOnRead { get; set; }

        public int ChildKeyCalls { get; private set; }

        public int TryGetCalls { get; private set; }

        public override bool TryGet(string key, out string? value)
        {
            TryGetCalls++;
            ThrowIfArmed();
            return base.TryGet(key, out value);
        }

        public override IEnumerable<string> GetChildKeys(IEnumerable<string> earlierKeys, string? parentPath)
        {
            ChildKeyCalls++;
            ThrowIfArmed();
            return base.GetChildKeys(earlierKeys, parentPath);
        }

        private void ThrowIfArmed()
        {
            if (ThrowCollectionModified)
            {
                throw new InvalidOperationException("Collection was modified; enumeration operation may not execute.");
            }

            if (ThrowOnRead is { } exception)
            {
                throw exception;
            }
        }
    }

    // A ConfigurationManager rebuild loads its new providers before swapping them in; one that
    // fails aborts the swap, and the root keeps serving the old, complete providers. The
    // failure recorded against the provider that never joined must not hold forever.
    [Fact]
    public void ConfigurationManagerRebuildFails_ProviderNeverJoins_NoPermanentHold()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = new ConfigurationManager();
        IConfigurationBuilder builder = config;
        var extra = new MemoryConfigurationSource { InitialData = new Dictionary<string, string?> { ["Extra"] = "x" } };
        builder.Add(extra);
        config.AddJsonFile(path, optional: false, reloadOnChange: false);
        builder.Add(ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var completeness = ((IConfigurationBackedSecretSource)services.GetRequiredService<ISecretSource>()).Completeness;
        Assert.False(completeness.ShouldHold());

        WriteAtomically(path, Truncated);
        Assert.ThrowsAny<Exception>(() => builder.Sources.Remove(extra)); // the rebuild's load fails
        Assert.Equal(1, LoadErrorCount(logs));
        Assert.Equal("v1", config["CredProx:Secrets:contoso-key"]); // the old provider still serves

        Assert.False(completeness.ShouldHold());
    }

    // A registry watched through two signals (a host secret source and the root) can be asked
    // to rebind from two threads at once. The binds must not overlap: an older bind that
    // finishes last would otherwise commit over the newer one.
    [Fact]
    public async Task TwoTriggersOnTwoThreads_TheLaterBindCommitsLast()
    {
        using var config = (ConfigurationRoot)new ConfigurationBuilder().Add(ProbeSource()).Build();
        var source = new FiringSecretSource();
        var calls = 0;
        using var firstEntered = new ManualResetEventSlim();
        using var releaseFirst = new ManualResetEventSlim();
        var registry = new ReloadingRegistry<BindResult>(
            new BindResult(0),
            _ =>
            {
                var call = Interlocked.Increment(ref calls);
                if (call == 1)
                {
                    firstEntered.Set();
                    releaseFirst.Wait(TimeSpan.FromSeconds(15)); // the slow, OLDER bind
                }

                return new BindResult(call);
            },
            source,
            config,
            _ => { },
            _ => { });

        var older = Task.Run(source.Fire);
        Assert.True(firstEntered.Wait(TimeSpan.FromSeconds(15)));
        var newer = Task.Run(() => Probe(config).Reload());
        await Task.WhenAny(newer, Task.Delay(500)); // unserialized, the newer bind commits here
        releaseFirst.Set();
        await Task.WhenAll(older, newer);

        Assert.Equal(2, calls);
        Assert.Equal(2, registry.Current.Call);
    }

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

    // An IGNORED failure during a ConfigurationManager rebuild does not abort the swap: the
    // failed provider joins the root right after, empty. A hold check that lands between the
    // failure and the swap (here: from a provider loaded after the JSON one in the same
    // rebuild) must not drop the failure as "never joined".
    [Fact]
    public void ConfigurationManagerRebuild_IgnoredFailure_CheckedBeforeTheSwap_StillHolds()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        using var config = new ConfigurationManager();
        IConfigurationBuilder builder = config;
        builder.Add(new MemoryConfigurationSource { InitialData = FabrikamData });
        var extra = new MemoryConfigurationSource { InitialData = new Dictionary<string, string?> { ["Extra"] = "x" } };
        builder.Add(extra);
        config.AddJsonFile(path, optional: false, reloadOnChange: false);
        builder.Sources.OfType<FileConfigurationSource>().Single().OnLoadException = context => context.Ignore = true;
        var hook = new LoadHookSource();
        builder.Add(hook);
        builder.Add(ProbeSource());
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var completeness = ((IConfigurationBackedSecretSource)services.GetRequiredService<ISecretSource>()).Completeness;
        var registry1 = registry.Current;

        WriteAtomically(path, Truncated);
        var checkedMidRebuild = false;
        hook.OnLoad = () =>
        {
            checkedMidRebuild = true;
            Assert.True(completeness.ShouldHold()); // the failure is recorded, the swap not yet done
        };
        builder.Sources.Remove(extra); // rebuild: the JSON load fails (ignored), then the hook loads
        hook.OnLoad = null;

        Assert.True(checkedMidRebuild);
        Assert.Null(config["CredProx:Secrets:contoso-key"]); // the failed provider joined, empty
        Assert.True(completeness.ShouldHold());
        Assert.Same(registry1, registry.Current);
    }

    // A required file deleted (the provider reloads it as empty), then recopied in the watcher's
    // gap: no reload ever delivers it. File existence alone must not release the hold - the
    // provider still holds nothing. CredProx reloads the provider itself, then releases.
    [Fact]
    public async Task RequiredFileRecopiedInTheWatcherGap_HoldsUntilTheProviderHasItBack()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var files = new GatedFileProvider(_dir);
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .AddInMemoryCollection(FabrikamData)
            .Add(new JsonConfigurationSource
            {
                FileProvider = files,
                Path = Path.GetFileName(path),
                Optional = false,
                ReloadOnChange = true,
                ReloadDelay = 0,
            })
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var registry1 = registry.Current;

        File.Delete(path);
        files.Fire(); // the watcher delivers the deletion: the provider reloads it as empty
        Assert.Null(config["CredProx:Secrets:contoso-key"]);
        Assert.Same(registry1, registry.Current);

        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v2"))); // no watcher event
        Probe(config).Reload();
        Assert.Contains("contoso", registry.Current.Names); // never released onto the empty provider

        await WaitUntil(
            () => config["CredProx:Secrets:contoso-key"] == "v2"
                && !ReferenceEquals(registry1, registry.Current),
            "CredProx's own reload of the provider and the rebind");
        Assert.Contains("contoso", registry.Current.Names);
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
    }

    // The missing-file check asks the host's file provider; whatever that throws must not
    // escape the hold check, and it is no evidence the file is gone.
    [Fact]
    public void FileProviderThrows_MissingCheckReadsAsPresent()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var files = new GatedFileProvider(_dir);
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .Add(new JsonConfigurationSource
            {
                FileProvider = files,
                Path = Path.GetFileName(path),
                Optional = false,
                ReloadOnChange = true,
            })
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var completeness = ((IConfigurationBackedSecretSource)services.GetRequiredService<ISecretSource>()).Completeness;

        files.ThrowOnGetFileInfo = true;

        Assert.False(completeness.ShouldHold());
    }

    /// <summary>A physical file provider whose change events the test delivers by hand.</summary>
    private sealed class GatedFileProvider(string root) : IFileProvider
    {
        private readonly PhysicalFileProvider _inner = new(root);
        private CancellationTokenSource _cts = new();

        public IFileInfo GetFileInfo(string subpath) =>
            ThrowOnGetFileInfo ? throw new IOException("the host's file provider failed") : _inner.GetFileInfo(subpath);

        public IDirectoryContents GetDirectoryContents(string subpath) => _inner.GetDirectoryContents(subpath);

        public bool ThrowOnGetFileInfo { get; set; }

        public IChangeToken Watch(string filter) => new CancellationChangeToken(Volatile.Read(ref _cts).Token);

        public void Fire() => Interlocked.Exchange(ref _cts, new CancellationTokenSource()).Cancel();
    }

    private sealed class LoadHookSource : IConfigurationSource
    {
        public Action? OnLoad { get; set; }

        public IConfigurationProvider Build(IConfigurationBuilder builder) => new LoadHookProvider(this);

        private sealed class LoadHookProvider(LoadHookSource source) : ConfigurationProvider
        {
            public override void Load() => source.OnLoad?.Invoke();
        }
    }

    // Check-then-read: a file that fails WHILE a bind reads must not leave a partial result.
    // The hook provider sits before the file in the root, so the moment the bind enumerates
    // the hooked section it breaks the file and waits for the failure to be recorded; the
    // file's keys then read empty for the rest of that bind.
    private static readonly Dictionary<string, string?> FabrikamData = new()
    {
        ["CredProx:Credentials:fabrikam:Type"] = "StaticKey",
        ["CredProx:Credentials:fabrikam:Secret"] = "secret:fabrikam-key",
        ["CredProx:Credentials:fabrikam:Name"] = "X-Fabrikam",
        ["CredProx:Secrets:fabrikam-key"] = "v-fab",
    };

    private static Action BreakAndWaitForTheRecord(string path, CapturingLoggerFactory logs) => () =>
    {
        WriteAtomically(path, Truncated);
        Assert.True(SpinWait.SpinUntil(() => LoadErrorCount(logs) == 1, TimeSpan.FromSeconds(15)),
            "the failure was never recorded");
    };

    [Fact]
    public void FileFailsDuringTheCredentialRebind_PartialRegistryIsDiscarded()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var hook = new HookSource(FabrikamData);
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .Add(hook)
            .AddJsonFile(path, optional: false, reloadOnChange: true)
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var registry1 = registry.Current;
        Assert.Contains("contoso", registry1.Names);
        Assert.Contains("fabrikam", registry1.Names);

        hook.Provider.Arm("CredProx:Credentials", BreakAndWaitForTheRecord(path, logs));
        Probe(config).Reload();

        Assert.True(hook.Provider.Fired);
        Assert.Same(registry1, registry.Current);
    }

    [Fact]
    public async Task FileFailsDuringTheSecretCapture_PartialSnapshotIsDiscarded()
    {
        var path = PathFor();
        WriteAtomically(path, GoodJson(("contoso", "contoso-key", "v1")));
        var hook = new HookSource(FabrikamData);
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .Add(hook)
            .AddJsonFile(path, optional: false, reloadOnChange: true)
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        using var services = BuildServices(config, logs);
        var secrets = services.GetRequiredService<ISecretSource>();
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));

        hook.Provider.Arm("CredProx:Secrets", BreakAndWaitForTheRecord(path, logs));
        Probe(config).Reload();

        Assert.True(hook.Provider.Fired);
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
    }

    [Fact]
    public void FileFailsDuringTheCallerRebind_PartialGenerationIsDiscarded()
    {
        var path = PathFor();
        var hash = "sha256:" + new string('a', 64);
        WriteAtomically(path,
            "{\"CredProx\":{\"Callers\":{\"app-a\":{\"Keys\":[{\"KeyId\":\"k1\",\"KeyHash\":\"" + hash + "\"}]}}}}");
        var hook = new HookSource(new Dictionary<string, string?>
        {
            ["CredProx:Callers:app-b:Keys:0:KeyId"] = "k2",
            ["CredProx:Callers:app-b:Keys:0:KeyHash"] = hash,
        });
        using var config = (ConfigurationRoot)new ConfigurationBuilder()
            .Add(hook)
            .AddJsonFile(path, optional: false, reloadOnChange: true)
            .Add(ProbeSource())
            .Build();
        var logs = new CapturingLoggerFactory();
        var secretSource = new ConfigurationSecretSource(config, new LoggerAdapter(logs.CreateLogger("completeness")));
        var callers = new CallerRegistryProvider(
            new CallerBinder(config, new SecretAccessorFactory(secretSource), []),
            [],
            config,
            secretSource,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<CallerRegistryProvider>.Instance);
        var generation1 = callers.CurrentGeneration;
        Assert.True(generation1.Registry.TryGet("app-a", out _));

        hook.Provider.Arm("CredProx:Callers", BreakAndWaitForTheRecord(path, logs));
        Probe(config).Reload();

        Assert.True(hook.Provider.Fired);
        Assert.Same(generation1, callers.CurrentGeneration);
    }

    private sealed class LoggerAdapter(ILogger inner) : ILogger<ConfigurationCompleteness>
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => inner.BeginScope(state);

        public bool IsEnabled(LogLevel logLevel) => inner.IsEnabled(logLevel);

        public void Log<TState>(
            LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            inner.Log(logLevel, eventId, state, exception, formatter);
    }

    /// <summary>A memory source whose provider runs a one-shot action when a bind enumerates a section.</summary>
    private sealed class HookSource(IDictionary<string, string?> data) : IConfigurationSource
    {
        public HookProvider Provider { get; } = new(new MemoryConfigurationSource { InitialData = data });

        public IConfigurationProvider Build(IConfigurationBuilder builder) => Provider;
    }

    private sealed class HookProvider(MemoryConfigurationSource source) : MemoryConfigurationProvider(source)
    {
        private string? _section;
        private Action? _action;

        public bool Fired { get; private set; }

        public void Arm(string section, Action action)
        {
            _section = section;
            _action = action;
        }

        public override IEnumerable<string> GetChildKeys(IEnumerable<string> earlierKeys, string? parentPath)
        {
            if (_action is { } action && string.Equals(parentPath, _section, StringComparison.OrdinalIgnoreCase))
            {
                _action = null;
                Fired = true;
                action();
            }

            return base.GetChildKeys(earlierKeys, parentPath);
        }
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

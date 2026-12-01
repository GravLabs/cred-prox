using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// §5.2 "Secrets" row: <c>secret:</c> references resolve. Resolved values come from the
/// snapshot the secret source keeps current itself (lead rulings 2026-11-27 17:32Z, 17:46Z,
/// 17:53Z): a completely-loaded reload advances it - registries do not drive it - and a
/// registry whose rebind fails is kept while the kept registry resolves the new values
/// (generalized 4b); on a failed load nothing fires and nothing advances - the previous
/// registry AND its secrets are kept (4a).
/// </summary>
public sealed class ConfigurationSecretSourceTests
{
    [Fact]
    public void Scheme_IsSecret()
    {
        Assert.Equal("secret", CreateSource(out _).Scheme);
    }

    [Fact]
    public async Task GetSecretAsync_ResolvesValuesFromSecretsSection()
    {
        var source = CreateSource(out _, ("CredProx:Secrets:contoso-client-id", "client-123"));

        Assert.Equal("client-123", await source.GetSecretAsync("contoso-client-id", default));
    }

    [Fact]
    public async Task GetSecretAsync_UnknownName_ReturnsNull()
    {
        var source = CreateSource(out _);

        Assert.Null(await source.GetSecretAsync("nope", default));
    }

    [Fact]
    public async Task GetSecretAsync_RejectsNullName()
    {
        var source = CreateSource(out _);

        await Assert.ThrowsAsync<ArgumentNullException>(() => source.GetSecretAsync(null!, default).AsTask());
    }

    [Fact]
    public async Task Reload_Complete_AdvancesValues_WithoutAnyRegistry()
    {
        var source = CreateSource(out var provider, ("CredProx:Secrets:contoso-client-id", "v1"));
        Assert.Equal("v1", await source.GetSecretAsync("contoso-client-id", default));

        provider.Set("CredProx:Secrets:contoso-client-id", "v2");
        provider.Reload();

        // The source owns the capture (lead ruling 2026-11-27 17:53Z): a completely-loaded
        // reload advances the snapshot - reads recapture from the pairing token - with no
        // registry wired at all here. Registries follow the values, not the other way round.
        Assert.Equal("v2", await source.GetSecretAsync("contoso-client-id", default));

        provider.FailReload(); // the failed-load shape: data cleared, no signal ever fired

        // 4a: nothing fired, so nothing recaptured - the snapshot survives its provider
        // being emptied. That is the whole point of the defect fix.
        Assert.Equal("v2", await source.GetSecretAsync("contoso-client-id", default));
    }

    [Fact]
    public void GetChangeToken_FiresOnReload()
    {
        var source = CreateSource(out var provider);
        var token = source.GetChangeToken();
        var fired = false;
        token.RegisterChangeCallback(_ => fired = true, state: null);

        provider.Reload();

        Assert.True(fired);
    }

    [Fact]
    public void GetChangeToken_KeepsFiringAcrossReloads()
    {
        var source = CreateSource(out var provider);

        var first = source.GetChangeToken();
        provider.Reload();

        var second = source.GetChangeToken();
        provider.Reload();

        var firstFired = false;
        var secondFired = false;
        first.RegisterChangeCallback(_ => firstFired = true, state: null);
        second.RegisterChangeCallback(_ => secondFired = true, state: null);

        Assert.True(firstFired);
        Assert.True(secondFired);
    }

    // Lead ruling 17:32Z, cell 1 (d6 lever 2): a file reload that fails to parse clears
    // the provider's data and fires no signal at all (FailReload mirrors the shape
    // JsonConfigurationProvider leaves behind). The credential registry is kept; the
    // config secret must still resolve - old secret with old registry, so minting lives.
    [Fact]
    public async Task FailedReload_SecretStillResolves_RegistryKept()
    {
        var (services, reloadable) = BuildRegistry(CredentialEntries(), logs: null);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var before = registry.Current;
        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));

        reloadable.FailReload();

        Assert.Equal("v1", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Same(before, registry.Current);
    }

    // Lead ruling 17:32Z, cell 2: rotation through a good reload takes effect at its
    // rebind - the snapshot must not fossilize.
    [Fact]
    public async Task Rotation_ThroughGoodReload_TakesEffectAtRebind()
    {
        var logs = new CapturingLoggerFactory();
        var (services, reloadable) = BuildRegistry(CredentialEntries(), logs);
        // Resolve the provider first: its constructor arms the rebind watch (lazy singleton).
        Assert.NotNull(services.GetRequiredService<CredentialRegistryProvider>().Current.Get("contoso"));
        var secrets = services.GetRequiredService<ISecretSource>();

        reloadable.Set("CredProx:Secrets:contoso-key", "v2");
        reloadable.Reload();

        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Information
            && e.Message.Contains("credentials rebound", StringComparison.Ordinal));
    }

    // Lead ruling 17:32Z, cell 3: a key REMOVED by a good reload is gone after its
    // rebind - deliberate removal still takes effect.
    [Fact]
    public async Task RemovedSecret_ThroughGoodReload_IsGoneAfterRebind()
    {
        var (services, reloadable) = BuildRegistry(CredentialEntries(), logs: null);
        // Provider first: the rebind that makes the removal take effect needs its watch.
        Assert.NotNull(services.GetRequiredService<CredentialRegistryProvider>().Current.Get("contoso"));
        var secrets = services.GetRequiredService<ISecretSource>();
        Assert.Equal("x1", await secrets.GetSecretAsync("extra-key", default));

        reloadable.Remove("CredProx:Secrets:extra-key");
        reloadable.Reload();

        Assert.Null(await secrets.GetSecretAsync("extra-key", default));
    }

    // Lead ruling 17:32Z cell 4, rewritten to the generalized-4b reading the 17:46Z ruling
    // opened and the 17:53Z ruling confirmed: a reload that LOADS completely advances the
    // snapshot even when every registry's rebind fails - the kept registry resolves the new
    // values, exactly what live reads did before the snapshot existed (rotation-ready: the
    // old secret may be revoked). A failed LOAD is what stays frozen (4a).
    [Fact]
    public async Task FailedRebind_OnGoodParse_KeepsRegistry_ResolvesNewValues()
    {
        var logs = new CapturingLoggerFactory();
        var (services, reloadable) = BuildRegistry(CredentialEntries(), logs);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        var secrets = services.GetRequiredService<ISecretSource>();
        var before = registry.Current;

        reloadable.Set("CredProx:Credentials:broken:Type", "Magic"); // unknown type: rebind fails
        reloadable.Set("CredProx:Secrets:contoso-key", "v2");
        reloadable.Reload();

        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Error
            && e.Message.Contains("failed to rebind", StringComparison.Ordinal)
            && e.Message.Contains("keeping the previous registry", StringComparison.Ordinal));
        Assert.Same(before, registry.Current);
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default)); // generalized 4b
    }

    // Lead ruling 17:46Z, cell 4b - INTENDED behavior, pinned deliberately: a mixed rebind
    // (credentials fail while the connection registry rebinds cleanly) leaves the kept
    // credential registry resolving the NEW secret, because the complete load advanced the
    // snapshot - registries do not gate it (17:53Z). Why intended: the configuration loaded
    // completely (the invariant the snapshot keeps), the old secret may already be revoked
    // at the vendor, and this is exactly what live reads did before the snapshot existed -
    // no regression. What stays forbidden (4a) is a load that never completes.
    [Fact]
    public async Task MixedRebind_KeptCredentialRegistry_ResolvesTheNewValues()
    {
        var logs = new CapturingLoggerFactory();
        var source = new ReloadableMemoryConfigurationSource(CredentialEntries());
        var config = new ConfigurationBuilder().Add(source).Build();
        var reloadable = (ReloadableMemoryConfigurationProvider)config.Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();

        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(logs);
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(config);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxCredentials(config);
        var provider = services.BuildServiceProvider();

        var registry = provider.GetRequiredService<CredentialRegistryProvider>();
        var secrets = provider.GetRequiredService<ISecretSource>();
        var before = registry.Current;

        // Arm the connection watch over the SAME secret source instance, as the
        // reverse-proxy host wires it; empty CredProx:Connections rebinds cleanly.
        var connections = new ConnectionRegistryProvider(
            new ConnectionBinder(config, new SecretAccessorFactory(secrets), logs),
            secrets,
            logs.CreateLogger<ConnectionRegistryProvider>());

        reloadable.Set("CredProx:Credentials:broken:Type", "Magic"); // credential rebind fails
        reloadable.Set("CredProx:Secrets:contoso-key", "v2");
        reloadable.Reload();

        Assert.Same(before, registry.Current); // the credential registry is kept...
        Assert.NotNull(connections.Current);   // ...and the connections rebind succeeded
        Assert.Contains(logs.Entries, e => e.Level == LogLevel.Error
            && e.Message.Contains("credentials failed to rebind", StringComparison.Ordinal));
        Assert.Contains(logs.Entries, e => e.Message.Contains("connections rebound", StringComparison.Ordinal));
        // The complete load re-captured the snapshot: the kept registry resolves v2.
        Assert.Equal("v2", await secrets.GetSecretAsync("contoso-key", default));
    }

    // Lead ruling 17:53Z condition 1: CancellationTokenSource runs change callbacks in
    // REVERSE registration order, so the source's own eager refresh runs AFTER watchers
    // registered after it - and BEFORE them if registered first. What a read resolves must
    // not depend on that: the read-time recapture covers both. The probe registered before
    // the source exists fires last; the one registered after fires first, before the eager
    // refresh - both must already see the new value inside their own callback.
    [Fact]
    public async Task GetSecretAsync_RecapturesRegardlessOfCallbackRegistrationOrder()
    {
        var config = new ConfigurationBuilder()
            .Add(new ReloadableMemoryConfigurationSource(new Dictionary<string, string?>
            {
                ["CredProx:Secrets:k"] = "v1",
            }))
            .Build();
        var reloadable = (ReloadableMemoryConfigurationProvider)config.Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();

        ConfigurationSecretSource? source = null;
        string? seenByLateWatcher = null;
        string? seenByEarlyWatcher = null;

        // Registered BEFORE the source exists: fires LAST on the token.
        ChangeToken.OnChange(config.GetReloadToken,
            () => seenByLateWatcher = source!.GetSecretAsync("k", default).Result);

        source = new ConfigurationSecretSource(config);

        // Registered AFTER the source: fires FIRST, before the source's eager refresh
        // has run - the read must recapture on its own.
        ChangeToken.OnChange(config.GetReloadToken,
            () => seenByEarlyWatcher = source.GetSecretAsync("k", default).Result);

        Assert.Equal("v1", await source.GetSecretAsync("k", default));

        reloadable.Set("CredProx:Secrets:k", "v2");
        reloadable.Reload();

        Assert.Equal("v2", seenByEarlyWatcher); // ran before the eager refresh
        Assert.Equal("v2", seenByLateWatcher);  // ran after it
        Assert.Equal("v2", await source.GetSecretAsync("k", default));
    }

    // The 17:53Z condition-2 reproduction witness ran here as a characterization cell and
    // reported the gutting - secret null, registry replaced, no signal (log
    // s4b-u8b-focus2); the STOP on that report drew the fix ruling. The cell said it would
    // be replaced, not adjusted, when the fix lands: the completeness hold (ruling 18:03Z
    // with its additions) is asserted in ConfigurationCompletenessHoldTests.

    private static Dictionary<string, string?> CredentialEntries() => new()
    {
        ["CredProx:Credentials:contoso:Type"] = "StaticKey",
        ["CredProx:Credentials:contoso:Secret"] = "secret:contoso-key",
        ["CredProx:Credentials:contoso:Name"] = "X-Contoso",
        ["CredProx:Secrets:contoso-key"] = "v1",
        ["CredProx:Secrets:extra-key"] = "x1",
    };

    private static (ServiceProvider Services, ReloadableMemoryConfigurationProvider Reloadable) BuildRegistry(
        Dictionary<string, string?> entries, CapturingLoggerFactory? logs)
    {
        var source = new ReloadableMemoryConfigurationSource(entries);
        var config = new ConfigurationBuilder().Add(source).Build();

        var services = new ServiceCollection();
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(config);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxCredentials(config);
        if (logs is not null)
        {
            services.AddSingleton<ILoggerFactory>(logs);
        }

        return (services.BuildServiceProvider(),
            (ReloadableMemoryConfigurationProvider)config.Providers
                .OfType<ReloadableMemoryConfigurationProvider>().Single());
    }

    private static ConfigurationSecretSource CreateSource(
        out ReloadableMemoryConfigurationProvider provider,
        params (string Key, string? Value)[] data)
    {
        var dictionary = data.ToDictionary(d => d.Key, d => d.Value, StringComparer.OrdinalIgnoreCase);
        var configuration = new ConfigurationBuilder()
            .Add(new ReloadableMemoryConfigurationSource(dictionary))
            .Build();
        provider = (ReloadableMemoryConfigurationProvider)configuration.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single();
        return new ConfigurationSecretSource(configuration);
    }
}

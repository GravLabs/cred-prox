using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// A host that replaces <see cref="ISecretSource"/> with a source that does not watch
/// configuration still edits destinations, connections and credentials in configuration.
/// That source's change token fires only when the host raises it, so the configuration's
/// reload token is the signal every registry must follow. A config-backed host keeps
/// rebinding once per reload.
/// </summary>
public sealed class CustomSecretSourceReloadTests
{
    private static readonly string CertificatePem =
        TestCertificates.PemBundle(TestCertificates.CreateSelfSigned("reload-host"));

    private static (IServiceProvider Services, ReloadableMemoryConfigurationProvider Reloadable, List<string?> Logs) Host(
        bool replaceSecretSource)
    {
        var entries = new Dictionary<string, string?>
        {
            ["CredProx:Destinations:acme:Template"] = "https://vendor.invalid/static",
            ["CredProx:Connections:contoso:ClientCertificate"] = "secret:contoso-cert",
            ["CredProx:Credentials:first:Type"] = "StaticKey",
            ["CredProx:Credentials:first:Secret"] = "secret:first-key",
            ["CredProx:Credentials:first:Name"] = "X-Key",
        };
        if (!replaceSecretSource)
        {
            entries["CredProx:Secrets:contoso-cert"] = CertificatePem;
            entries["CredProx:Secrets:fabrikam-cert"] = CertificatePem;
            entries["CredProx:Secrets:first-key"] = "first-value";
            entries["CredProx:Secrets:second-key"] = "second-value";
        }

        var config = new ConfigurationBuilder().Add(new ReloadableMemoryConfigurationSource(entries)).Build();
        var logs = new List<string?>();
        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(new LoggerFactory([new CapturingLoggerProvider(logs)]));
        if (replaceSecretSource)
        {
            services.AddSingleton<ISecretSource>(new HostSecretSource());
        }

        services.AddCredProx(config);
        services.AddReverseProxy().AddCredProx();
        var provider = services.BuildServiceProvider();

        // The initial binds, as the startup validator would run them.
        _ = provider.GetRequiredService<DestinationRegistryProvider>().Current;
        _ = provider.GetRequiredService<ConnectionRegistryProvider>().Current;
        _ = provider.GetRequiredService<CredentialRegistryProvider>().Current;

        return (provider, config.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single(), logs);
    }

    [Fact]
    public void CustomSecretSource_ConfigurationReload_RebindsDestinations()
    {
        var (services, reloadable, _) = Host(replaceSecretSource: true);
        var registry = services.GetRequiredService<DestinationRegistryProvider>();
        Assert.False(registry.Current.TryGet("beta", out _));

        reloadable.Set("CredProx:Destinations:beta:Template", "https://other.invalid/static");
        reloadable.Reload();

        Assert.True(registry.Current.TryGet("beta", out _));
        Assert.True(registry.Current.TryGet("acme", out _));
    }

    [Fact]
    public void CustomSecretSource_ConfigurationReload_RebindsConnections()
    {
        var (services, reloadable, _) = Host(replaceSecretSource: true);
        var registry = services.GetRequiredService<ConnectionRegistryProvider>();
        Assert.False(registry.Current.TryGet("fabrikam", out _));

        reloadable.Set("CredProx:Connections:fabrikam:ClientCertificate", "secret:fabrikam-cert");
        reloadable.Reload();

        Assert.True(registry.Current.TryGet("fabrikam", out _));
        Assert.True(registry.Current.TryGet("contoso", out _));
    }

    [Fact]
    public void CustomSecretSource_ConfigurationReload_RebindsCredentials()
    {
        var (services, reloadable, _) = Host(replaceSecretSource: true);
        var registry = services.GetRequiredService<CredentialRegistryProvider>();
        Assert.False(registry.Current.TryGet("second", out _));

        reloadable.Set("CredProx:Credentials:second:Type", "StaticKey");
        reloadable.Set("CredProx:Credentials:second:Secret", "secret:second-key");
        reloadable.Set("CredProx:Credentials:second:Name", "X-Key");
        reloadable.Reload();

        Assert.True(registry.Current.TryGet("second", out _));
        Assert.True(registry.Current.TryGet("first", out _));
    }

    [Fact]
    public void ConfigBackedSecretSource_ConfigurationReload_RebindsEachRegistryOnce()
    {
        // The config-backed source already fires on every reload of the same root, so the
        // registries skip the second watch: one rebind per registry per reload.
        var (services, reloadable, logs) = Host(replaceSecretSource: false);

        reloadable.Set("CredProx:Destinations:beta:Template", "https://other.invalid/static");
        reloadable.Reload();

        Assert.True(services.GetRequiredService<DestinationRegistryProvider>().Current.TryGet("beta", out _));
        Assert.Single(logs, static line => line == "CredProx destinations rebound after a configuration change.");
        Assert.Single(logs, static line => line == "CredProx connections rebound after a configuration change.");
        Assert.Single(logs, static line => line == "CredProx credentials rebound after a configuration change.");
    }

    /// <summary>
    /// A host's own secret store: it serves the values and never signals a change, so a
    /// configuration edit is visible to the registries only through the reload token.
    /// </summary>
    private sealed class HostSecretSource : ISecretSource
    {
        private readonly Dictionary<string, string> _values = new(StringComparer.Ordinal)
        {
            ["contoso-cert"] = CertificatePem,
            ["fabrikam-cert"] = CertificatePem,
            ["first-key"] = "first-value",
            ["second-key"] = "second-value",
        };

        public string Scheme => "host";

        public ValueTask<string?> GetSecretAsync(string name, CancellationToken cancellationToken) =>
            new(_values.TryGetValue(name, out var value) ? value : null);

        public IChangeToken GetChangeToken() => new CancellationChangeToken(CancellationToken.None);
    }
}

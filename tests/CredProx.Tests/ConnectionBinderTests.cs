using System.Security.Cryptography.X509Certificates;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// <c>CredProx:Connections</c> startup binding and certificate rotation (
/// "Connections"): the certificate loads at startup (a wrong password fails startup,
/// naming the connection but never the password), a rotated secret value bumps the
/// version stamp the client factory compares, and a broken rotation keeps serving the
/// previous certificate.
/// </summary>
public sealed class ConnectionBinderTests
{
    private readonly X509Certificate2 _first = TestCertificates.CreateSelfSigned("conn-first");
    private readonly X509Certificate2 _second = TestCertificates.CreateSelfSigned("conn-second");

    private static (IConfiguration Config, ReloadableMemoryConfigurationProvider Reloadable) ConfigWith(
        Dictionary<string, string?> entries)
    {
        var source = new ReloadableMemoryConfigurationSource(entries);
        var config = new ConfigurationBuilder().Add(source).Build();
        return (config, (ReloadableMemoryConfigurationProvider)config.Providers.OfType<ReloadableMemoryConfigurationProvider>().Single());
    }

    private static ConnectionRegistry Bind(IConfiguration config) =>
        new ConnectionBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            NullLoggerFactory.Instance)
            .Bind();

    private Dictionary<string, string?> PfxConnection(string password = "p@ss") => new()
    {
        ["CredProx:Connections:contoso:ClientCertificate"] = "secret:contoso-cert",
        ["CredProx:Connections:contoso:ClientCertificatePassword"] = "secret:contoso-pw",
        ["CredProx:Secrets:contoso-cert"] = TestCertificates.PfxBase64(_first, password),
        ["CredProx:Secrets:contoso-pw"] = password,
    };

    [Fact]
    public void ValidConnection_LoadsAtStartup()
    {
        var (config, _) = ConfigWith(PfxConnection());

        var registry = Bind(config);

        var connection = registry.Get("contoso");
        Assert.Equal(_first.Thumbprint, connection.Certificate.Thumbprint);
        Assert.Equal(1, connection.Version);
        Assert.Equal("secret:contoso-cert", connection.CertificateReference);
    }

    [Fact]
    public void MissingClientCertificate_FailsStartup()
    {
        var (config, _) = ConfigWith(new Dictionary<string, string?>
        {
            ["CredProx:Connections:contoso:ClientCertificatePassword"] = "secret:pw",
        });

        var error = Assert.Throws<OptionsValidationException>(() => Bind(config));
        Assert.Contains("contoso", error.Message);
        Assert.Contains("no ClientCertificate", error.Message);
    }

    [Fact]
    public void UnresolvableCertificateSecret_FailsStartupNamingTheReference()
    {
        var (config, _) = ConfigWith(new Dictionary<string, string?>
        {
            ["CredProx:Connections:contoso:ClientCertificate"] = "secret:nowhere",
        });

        var error = Assert.Throws<OptionsValidationException>(() => Bind(config));
        Assert.Contains("contoso", error.Message);
        Assert.Contains("nowhere", error.Message);
    }

    // A literal ClientCertificate is the key material itself: a load failure must name the
    // connection and the failure kind without copying the loader's text, which quotes it.
    [Fact]
    public void BrokenLiteralCertificate_FailsStartupWithoutEchoingIt()
    {
        const string literal = "-----BEGIN PRIVATE KEY-----\nTOP-SECRET-KEY-MATERIAL\n-----END PRIVATE KEY-----";
        var (config, _) = ConfigWith(new Dictionary<string, string?>
        {
            ["CredProx:Connections:contoso:ClientCertificate"] = literal,
        });

        var error = Assert.Throws<OptionsValidationException>(() => Bind(config));
        Assert.Contains("contoso", error.Message);
        Assert.Contains("ClientCertificate", error.Message);
        Assert.DoesNotContain("TOP-SECRET-KEY-MATERIAL", error.Message);
    }

    [Fact]
    public void WrongPassword_FailsStartupWithoutEchoingIt()
    {
        var (config, _) = ConfigWith(new Dictionary<string, string?>
        {
            ["CredProx:Connections:contoso:ClientCertificate"] = "secret:contoso-cert",
            ["CredProx:Connections:contoso:ClientCertificatePassword"] = "secret:contoso-pw",
            ["CredProx:Secrets:contoso-cert"] = TestCertificates.PfxBase64(_first, "real-p@ss"),
            ["CredProx:Secrets:contoso-pw"] = "wrong-p@ss",
        });

        var error = Assert.Throws<OptionsValidationException>(() => Bind(config));
        Assert.Contains("contoso", error.Message);
        Assert.DoesNotContain("wrong-p@ss", error.Message);
        Assert.DoesNotContain("real-p@ss", error.Message);
    }

    [Fact]
    public void RotatedSecretValue_ReloadsCertificateAndBumpsVersion()
    {
        // The rotation drives the real shape:
        // the secret source re-captures on the complete load, so the rebind's own refresh
        // and the kept object's next Refresh - resolve the new value.
        var (config, reloadable) = ConfigWith(PfxConnection(password: "p@ss"));
        var source = new ConfigurationSecretSource(config);
        var provider = new ConnectionRegistryProvider(
            new ConnectionBinder(config, new SecretAccessorFactory(source), NullLoggerFactory.Instance),
            source,
            NullLogger<ConnectionRegistryProvider>.Instance);
        var connection = provider.Current.Get("contoso");

        reloadable.Set("CredProx:Secrets:contoso-cert", TestCertificates.PfxBase64(_second, "p@ss"));
        reloadable.Reload();
        connection.Refresh();

        Assert.Equal(2, connection.Version);
        Assert.Equal(_second.Thumbprint, connection.Certificate.Thumbprint);
    }

    [Fact]
    public void UnchangedSecretValue_RefreshKeepsVersion()
    {
        var (config, reloadable) = ConfigWith(PfxConnection());
        var connection = Bind(config).Get("contoso");

        reloadable.Reload();
        connection.Refresh();

        Assert.Equal(1, connection.Version);
    }

    [Fact]
    public void BrokenRotatedValue_KeepsServingThePreviousCertificate()
    {
        var (config, reloadable) = ConfigWith(PfxConnection());
        var connection = Bind(config).Get("contoso");

        reloadable.Set("CredProx:Secrets:contoso-cert", "not-certificate-material");
        reloadable.Reload();
        connection.Refresh();

        Assert.Equal(1, connection.Version);
        Assert.Equal(_first.Thumbprint, connection.Certificate.Thumbprint);
    }

    [Fact]
    public async Task VanishedCertificateSecret_FailedLoadKeepsServing_GoodReloadRemovalIsGone()
    {
        // The two vanish shapes under the snapshot contract.
        // A FAILED load - the d6 truncated-save shape: data cleared, no change token - never
        // reaches the rebind, so the certificate keeps resolving from the snapshot with no
        // failure line at all: the previous registry AND its secrets are kept. A REMOVAL
        // through a GOOD reload is different: the successful rebind advances the snapshot and
        // the reference is gone from it; the kept connection then fails its re-read, says so
        // at error level naming the connection, and keeps serving the current certificate.
        var (config, reloadable) = ConfigWith(PfxConnection());
        var loggerFactory = new CapturingLoggerFactory();
        var source = new ConfigurationSecretSource(config);
        var provider = new ConnectionRegistryProvider(
            new ConnectionBinder(config, new SecretAccessorFactory(source), loggerFactory),
            source,
            loggerFactory.CreateLogger<ConnectionRegistryProvider>());
        var connection = provider.Current.Get("contoso");

        reloadable.FailReload();
        connection.Refresh();

        Assert.Equal(1, connection.Version);
        Assert.Equal(_first.Thumbprint, connection.Certificate.Thumbprint);
        Assert.NotNull(await source.GetSecretAsync("contoso-cert", default));
        Assert.DoesNotContain(loggerFactory.Entries,
            static e => e.Message.Contains("could not re-read", StringComparison.Ordinal));

        reloadable.Set("CredProx:Secrets:contoso-cert", null);
        reloadable.Reload(); // good reload: the rebind advances, the removal lands
        connection.Refresh();

        Assert.Null(await source.GetSecretAsync("contoso-cert", default));
        Assert.Equal(1, connection.Version);
        Assert.Equal(_first.Thumbprint, connection.Certificate.Thumbprint);
        Assert.Contains(loggerFactory.Entries, static e => e.Level == LogLevel.Error
            && e.Message.Contains("could not re-read", StringComparison.Ordinal)
            && e.Message.Contains("'contoso'", StringComparison.Ordinal)
            && e.Message.Contains("keeping the current certificate", StringComparison.Ordinal));
    }

    [Fact]
    public void UnknownConnectionName_FailsWithMessage()
    {
        var (config, _) = ConfigWith(PfxConnection());

        var registry = Bind(config);
        Assert.False(registry.TryGet("other", out _));
        Assert.Throws<InvalidOperationException>(() => registry.Get("other"));
    }
}

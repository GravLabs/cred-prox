using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// TimeSpan reads a bare number as days, so "60" would silently mean 60 days. Every TimeSpan
/// setting refuses a bare number at startup and names the key, the value and the fix; an
/// explicit TimeSpan form still binds.
/// </summary>
public sealed class BareNumberTimeSpanTests
{
    private const string Advice = "which is ambiguous (a bare number is read as days): write it as a TimeSpan such as 00:01:00, or 1.00:00:00 for one day.";

    [Theory]
    [InlineData("60")]
    [InlineData("1")]
    [InlineData("+60")]
    [InlineData("-60")]
    [InlineData(" 60 ")]
    public void CallerInterval_BareNumber_RefusesStartup(string raw)
    {
        var ex = Assert.Throws<OptionsValidationException>(() => CallerBinder(new()
        {
            ["CredProx:Callers:app-a:Limits:PermitsPerInterval"] = "10",
            ["CredProx:Callers:app-a:Limits:Interval"] = raw,
        }).Bind());

        Assert.Contains($"The caller 'app-a' declares Limits:Interval '{raw}', {Advice}", ex.Failures);
    }

    [Fact]
    public void CallerClusterInterval_BareNumber_RefusesStartup()
    {
        var ex = Assert.Throws<OptionsValidationException>(() => CallerBinder(new()
        {
            ["CredProx:Callers:app-a:Limits:PermitsPerInterval"] = "10",
            ["CredProx:Callers:app-a:Limits:Clusters:openai:Interval"] = "60",
        }).Bind());

        Assert.Contains(ex.Failures, f => f.Contains("Interval '60'", StringComparison.Ordinal) && f.EndsWith(Advice, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("00:01:00", 60)]
    [InlineData("1.00:00:00", 86400)]
    public void CallerInterval_ExplicitTimeSpan_Binds(string raw, int seconds)
    {
        var limits = CallerBinder(new()
        {
            ["CredProx:Callers:app-a:Limits:PermitsPerInterval"] = "10",
            ["CredProx:Callers:app-a:Limits:Interval"] = raw,
        }).Bind().Get("app-a").Limits!;

        Assert.Equal(TimeSpan.FromSeconds(seconds), limits.Interval);
    }

    [Theory]
    [InlineData("CredProx:Throttling:Interval", "Interval")]
    [InlineData("CredProx:Throttling:MaxQueueWait", "MaxQueueWait")]
    [InlineData("CredProx:Throttling:Clusters:vendor:MaxPause", "Clusters:vendor:MaxPause")]
    public void ThrottlingTimeSpan_BareNumber_RefusesStartup(string key, string path)
    {
        var config = Root(new() { ["CredProx:Throttling:PermitsPerInterval"] = "100", [key] = "60" });

        var ex = Assert.Throws<OptionsValidationException>(() => new ServiceCollection().AddCredProxThrottling(config));

        Assert.Contains($"declares '{path}' under 'CredProx:Throttling' as '60', {Advice}", ex.Message);
    }

    [Fact]
    public void HealthProbeInterval_BareNumber_RefusesStartup()
    {
        var config = Root(new() { ["CredProx:Health:ProbeInterval"] = "5" });

        var ex = Assert.Throws<OptionsValidationException>(() => new ServiceCollection().AddCredProxHealthProbes(config));

        Assert.Contains($"declares 'ProbeInterval' under 'CredProx:Health' as '5', {Advice}", ex.Message);
    }

    [Fact]
    public void ResilienceClusterBreakDuration_BareNumber_RefusesStartup()
    {
        var config = Root(new() { ["CredProx:Resilience:Clusters:vendor:BreakDuration"] = "30" });

        var ex = Assert.Throws<OptionsValidationException>(() => new ServiceCollection().AddCredProxResilience(config));

        Assert.Contains($"declares 'Clusters:vendor:BreakDuration' under 'CredProx:Resilience' as '30', {Advice}", ex.Message);
    }

    [Fact]
    public void ThrottlingTimeSpan_ExplicitForm_StillRegisters()
    {
        var config = Root(new()
        {
            ["CredProx:Throttling:PermitsPerInterval"] = "100",
            ["CredProx:Throttling:Interval"] = "00:00:01",
            ["CredProx:Throttling:MaxQueueWait"] = "00:00:05",
        });

        new ServiceCollection().AddCredProxThrottling(config);
    }

    [Fact]
    public void CredentialTimeSpan_BareNumber_IsRefusedByTheCredentialKeyWalk()
    {
        var errors = new List<string>();
        var section = Root(new() { ["CredProx:Credentials:login:DefaultLifetime"] = "3600" })
            .GetSection("CredProx:Credentials:login");

        ConfigKeyValidator.RejectUnknownKeys(
            section, typeof(LoginExchangeOptions), "credential 'login'", "CredProx:Credentials:login", errors);

        Assert.Equal(
            [$"The credential 'login' declares 'DefaultLifetime' under 'CredProx:Credentials:login' as '3600', {Advice}"],
            errors);
    }

    [Theory]
    [InlineData("60", true)]
    [InlineData("-1", true)]
    [InlineData("00:01:00", false)]
    [InlineData("1.00:00:00", false)]
    [InlineData("1.5", false)]
    [InlineData("abc", false)]
    [InlineData("", false)]
    public void IsBareNumber_ClassifiesOnlyWholeNumbers(string value, bool expected) =>
        Assert.Equal(expected, TimeSpanValues.IsBareNumber(value));

    private static CallerBinder CallerBinder(Dictionary<string, string?> entries)
    {
        entries["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1";
        entries["CredProx:Callers:app-a:Keys:0:KeyHash"] =
            "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("v1"))).ToLowerInvariant();
        var config = Root(entries);
        return new CallerBinder(
            config,
            new SecretAccessorFactory(new ConfigurationSecretSource(config)),
            [new CallerKeyRules()]);
    }

    private static IConfiguration Root(Dictionary<string, string?> entries) =>
        new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
}

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// A single value where a caller's list or block belongs (an environment variable, or a
/// JSON string written for an array) has no children, so it would bind as an empty list:
/// no restriction. The binder refuses each such shape at bind and at rebind.
/// </summary>
public sealed class CallerBinderScalarShapeTests
{
    private static CallerBinder Binder(Dictionary<string, string?> entries) =>
        new(
            new ConfigurationBuilder().AddInMemoryCollection(entries).Build(),
            new SecretAccessorFactory(new ConfigurationSecretSource(new ConfigurationBuilder().Build())),
            []);

    public static TheoryData<string, string, string> ScalarShapes => new()
    {
        { "Operations", "/v1/reports/*", "Operations" },
        { "Operations:0", "/v1/reports/*", "Operations:0" },
        { "Operations:0:Methods", "GET", "Operations:0:Methods" },
        { "Operations:0:Paths", "/v1/reports/*", "Operations:0:Paths" },
        { "Limits", "10", "Limits" },
        { "Limits:Clusters", "vendor", "Limits:Clusters" },
        { "Limits:Clusters:vendor", "10", "Limits:Clusters:vendor" },
    };

    [Theory]
    [MemberData(nameof(ScalarShapes))]
    public void ScalarWhereAListOrBlockBelongs_FailsBind(string key, string value, string path)
    {
        var ex = Assert.Throws<OptionsValidationException>(
            () => Binder(new() { [$"CredProx:Callers:app-a:{key}"] = value }).Bind());

        var failure = Assert.Single(ex.Failures);
        Assert.Contains($"declares '{path}' as a single value", failure, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(ScalarShapes))]
    public void ScalarWhereAListOrBlockBelongs_FailsRebind(string key, string value, string path)
    {
        var ex = Assert.Throws<OptionsValidationException>(
            () => Binder(new() { [$"CredProx:Callers:app-a:{key}"] = value }).Rebind());

        Assert.Contains(ex.Failures, f => f.Contains($"declares '{path}' as a single value", StringComparison.Ordinal));
    }

    [Fact]
    public void ListAndBlockShapes_StillBind()
    {
        var registry = Binder(new()
        {
            ["CredProx:Callers:app-a:Operations:0:Methods:0"] = "GET",
            ["CredProx:Callers:app-a:Operations:0:Paths:0"] = "/v1/reports/*",
            ["CredProx:Callers:app-a:Limits:Clusters:vendor:PermitsPerInterval"] = "10",
            ["CredProx:Callers:app-a:Limits:Clusters:vendor:Interval"] = "00:01:00",
        }).Bind();

        Assert.Single(registry.Get("app-a").Operations);
    }

    [Fact]
    public void BlankValue_ReadsAsAbsent()
    {
        // An empty environment variable is no value, as for every other caller key.
        var registry = Binder(new()
        {
            ["CredProx:Callers:app-a:Operations"] = "",
            ["CredProx:Callers:app-a:Limits:PermitsPerInterval"] = "5",
        }).Bind();

        Assert.Empty(registry.Get("app-a").Operations);
    }
}

using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using CredProx.Abstractions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Xunit;
using Yarp.ReverseProxy.Configuration;

namespace CredProx.Tests;

/// <summary>
/// The core options are bound once at registration; their bounds are reported by the startup
/// gate, at host start, together with every other startup problem.
/// </summary>
public sealed class CoreOptionsStartupTests
{
    private static IHost BuildHost(Dictionary<string, string?> entries) =>
        new HostBuilder()
            .ConfigureAppConfiguration(build => build.AddInMemoryCollection(entries))
            .ConfigureServices((context, services) =>
            {
                services.AddCredProxTokenCache();
                services.AddCredProxConfigurationSecrets(context.Configuration);
                services.AddCredProxBuiltInCredentials();
                services.AddCredProxCredentials(context.Configuration);
                services.AddRouting();
                services.AddReverseProxy().LoadFromMemory([], []).AddCredProx(context.Configuration);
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
            .Build();

    [Fact]
    public async Task NegativeAggregateBodyCap_RefusesAtStart_WithTheSameMessage()
    {
        // Building succeeds: the bound is a startup-gate failure, not a registration one.
        using var host = BuildHost(new() { ["CredProx:MaxAggregateBodyBytes"] = "-1" });

        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => host.StartAsync(default));
        Assert.Contains(
            "CredProx:MaxAggregateBodyBytes must be >= 0 (0 disables the aggregate body bound).",
            ex.Failures);
    }

    [Fact]
    public async Task BoundCoreOptions_AreTheInstanceTheProxyUses()
    {
        using var host = BuildHost(new() { ["CredProx:MaxAggregateBodyBytes"] = "1024" });
        await host.StartAsync(default);

        Assert.Equal(1024, host.Services.GetRequiredService<CredProxCoreOptions>().MaxAggregateBodyBytes);
        await host.StopAsync();
    }

    [Fact]
    public async Task NegativeAggregateBodyCap_RefusesAtStart_WhenNoCoreOptionsInstanceIsRegistered()
    {
        // A host whose services carry no CredProxCoreOptions (replaced or removed) still has
        // its CredProx section's bounds checked by the startup gate.
        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["CredProx:MaxAggregateBodyBytes"] = "-1" })
            .Build();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(config);
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(config);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxCredentials(config);
        services.AddReverseProxy().LoadFromMemory([], []).AddCredProx(config);
        services.RemoveAll<CredProxCoreOptions>();
        using var provider = services.BuildServiceProvider();
        Assert.Null(provider.GetService<CredProxCoreOptions>());

        var validator = new CredProxStartupValidator(
            provider,
            provider.GetServices<IProxyConfigProvider>(),
            config,
            provider.GetRequiredService<SecretReferenceValidator>(),
            provider.GetServices<IPresetSource>(),
            NullLogger<CredProxStartupValidator>.Instance);

        var ex = await Assert.ThrowsAsync<OptionsValidationException>(() => validator.StartAsync(default));
        Assert.Contains(
            "CredProx:MaxAggregateBodyBytes must be >= 0 (0 disables the aggregate body bound).",
            ex.Failures);
    }

    [Fact]
    public void Validator_AcceptsZeroAndRefusesNegative()
    {
        var validator = new CredProxCoreOptionsValidator();
        Assert.True(validator.Validate(null, new CredProxCoreOptions { MaxAggregateBodyBytes = 0 }).Succeeded);
        Assert.True(validator.Validate(null, new CredProxCoreOptions { MaxAggregateBodyBytes = -1 }).Failed);
    }
}

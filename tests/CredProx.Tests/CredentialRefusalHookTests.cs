using System.Text.Json;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The public provider-refusal hook: a third-party-style credential provider (public API
/// only — the test project reaches the registration seam through its own internals grant,
/// the provider itself touches nothing internal) refuses a request with a status, a
/// credprox.* code and a Retry-After; the caller sees exactly that. What the plugin sends
/// is validated: a status outside 4xx/5xx or a code outside the shipped shape falls back
/// to the generic 502 credprox.credential_unavailable. No vendor call happens in either
/// case — the refusal is the provider's answer, not a round trip.
/// </summary>
public sealed class CredentialRefusalHookTests
{
    public sealed class RefusingOptions
    {
        public string Value { get; set; } = "unused";
    }

    public sealed class RefusingProvider : ICredentialProvider<RefusingOptions>
    {
        public string Type => "Refusing";

        public int VendorCalls { get; private set; }

        public CredentialRefusalException? Refusal { get; set; }

        public ValueTask<string> GetCredentialAsync(
            RefusingOptions options,
            ISecretAccessor secrets,
            CredentialRequestContext context,
            CancellationToken cancellationToken)
        {
            if (Refusal is { } refusal)
            {
                throw refusal;
            }

            VendorCalls++;
            return new ValueTask<string>(options.Value);
        }
    }

    private (CredentialAttachFeature Feature, RefusingProvider Provider) Build(
        params (string Key, string? Value)[] credProxEntries)
    {
        var configuration = TestConfig.Root(
            credProxEntries.Select(e => ("CredProx:" + e.Key, e.Value)).ToArray());

        var services = new ServiceCollection();
        services.AddCredProxTokenCache();
        services.AddCredProxConfigurationSecrets(configuration);
        services.AddCredProxBuiltInCredentials();
        services.AddCredProxCredentialType<RefusingProvider, RefusingOptions>("Refusing");
        services.AddCredProxCredentials(configuration);
        var provider = services.BuildServiceProvider();

        var feature = new CredentialAttachFeature(
            provider.GetRequiredService<CredentialRegistryProvider>(),
            provider.GetRequiredService<ITokenCache>(),
            Microsoft.Extensions.Logging.Abstractions.NullLogger<CredentialAttachFeature>.Instance);
        return (feature, provider.GetRequiredService<RefusingProvider>());
    }

    private static readonly Dictionary<string, string> RefusalRoute =
        new() { [CredProxMetadata.Credential] = "contoso" };

    private async Task<(HttpContext Context, RefusingProvider Provider)> RunAsync(
        CredentialRefusalException refusal)
    {
        var (feature, provider) = Build(
            ("Credentials:contoso:Type", "Refusing"),
            ("Credentials:contoso:Value", "contoso-value"));
        provider.Refusal = refusal;

        var context = M4Contexts.Create(out _, RefusalRoute);
        await feature.ApplyAsync(context, default);
        return (context, provider);
    }

    [Fact]
    public async Task Refusal429_CarriesStatusRetryAfterAndCode_NoVendorCall()
    {
        var (context, provider) = await RunAsync(new CredentialRefusalException(
            StatusCodes.Status429TooManyRequests, "credprox.key_pool_cooled",
            "Every key in the pool is cooling down.", TimeSpan.FromSeconds(30)));

        Assert.Equal(429, (int)context.Response.StatusCode);
        Assert.Equal("30", context.Response.Headers["Retry-After"].ToString());
        Assert.Equal("credprox.key_pool_cooled", CodeOf(context));
        Assert.Equal(0, provider.VendorCalls);
    }

    [Fact]
    public async Task InvalidStatus_FallsBackTo502_NoVendorCall()
    {
        var (context, provider) = await RunAsync(new CredentialRefusalException(
            200, "credprox.key_pool_cooled", "Not a refusal status.", TimeSpan.FromSeconds(5)));

        Assert.Equal(502, (int)context.Response.StatusCode);
        Assert.Equal("credprox.credential_unavailable", CodeOf(context));
        Assert.Equal(0, provider.VendorCalls);
    }

    [Fact]
    public async Task InvalidCode_FallsBackTo502_NoVendorCall()
    {
        var (context, provider) = await RunAsync(new CredentialRefusalException(
            StatusCodes.Status429TooManyRequests, "bogus_code", "Not a credprox code.", null));

        Assert.Equal(502, (int)context.Response.StatusCode);
        Assert.Equal("credprox.credential_unavailable", CodeOf(context));
        Assert.Equal(0, provider.VendorCalls);
    }

    [Fact]
    public async Task ValidPluginCode_IsKeptVerbatim()
    {
        var (context, provider) = await RunAsync(new CredentialRefusalException(
            StatusCodes.Status403Forbidden, "credprox.custom_policy", "Policy refused.", null));

        Assert.Equal(403, (int)context.Response.StatusCode);
        Assert.Equal("credprox.custom_policy", CodeOf(context));
        Assert.Equal(0, provider.VendorCalls);
    }

    private static string CodeOf(HttpContext context)
    {
        using var document = JsonDocument.Parse(M4Contexts.ResponseBody(context));
        return document.RootElement.GetProperty("code").GetString()!;
    }
}
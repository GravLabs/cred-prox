using System.Net;
using CredProx;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;
namespace CredProx.Tests;
/// <summary>
/// One test per caller-stream audit fix, each written to fail against the code before
/// the fix: a host that started open must fail closed when a reload adds callers; the
/// backchannel guard must survive a host that registered its JWT bearer first; a
/// configured claim list must replace the defaults; client ids must match verbatim; a
/// scalar key written as a block must be refused; and the caller-key table must come
/// from the validated snapshot, never from live configuration.
/// </summary>
public sealed class StreamAFixTests
{
    private static string Hash(string value) =>
        "sha256:" + Convert.ToHexString(
            System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(value))).ToLowerInvariant();
    private static IConfiguration Config(params (string Key, string? Value)[] entries) =>
        new ConfigurationBuilder()
            .Add(new ReloadableMemoryConfigurationSource(
                entries.ToDictionary(e => e.Key, e => e.Value)))
            .Build();
    // #1: a host that starts with no callers must still enforce the callers a reload adds.
    [Fact]
    public async Task HostStartedOpen_EnforcesCallersAddedByReload()
    {
        var config = Config();
        var services = new ServiceCollection();
        services.AddCredProx(config);
        var provider = services.BuildServiceProvider()
            .GetRequiredService<CallerRegistryProvider>();
        Assert.Empty(provider.Current.CallerIds);
        var reloadable = (ReloadableMemoryConfigurationProvider)((Microsoft.Extensions.Configuration.ConfigurationRoot)config).Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();
        reloadable.Set("CredProx:Callers:app-a:Keys:0:KeyId", "k1");
        reloadable.Set("CredProx:Callers:app-a:Keys:0:KeyHash", Hash("secret"));
        reloadable.Reload();
        Assert.Contains("app-a", provider.Current.CallerIds);
        var context = M4Contexts.Create(out _);
        context.RequestServices = services.BuildServiceProvider();
        var feature = new CallerAuthenticationFeature();
        await feature.ApplyAsync(context, default);
        Assert.Equal(401, context.Response.StatusCode);
    }
    // #2: the backchannel guard survives a host that registered its JWT bearer first.
    [Fact]
    public void HostJwtBearerRegisteredFirst_KeepsTheRedirectGuard()
    {
        var services = new ServiceCollection();
        services.AddAuthentication().AddJwtBearer();
        services.AddCredProxCallerTokenAuthentication(
            new ConfigurationBuilder().AddInMemoryCollection([
                new KeyValuePair<string, string?>("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
                new KeyValuePair<string, string?>("CredProx:CallerToken:Audience", "api://credprox"),
            ]).Build());
        var bearer = services.BuildServiceProvider()
            .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(CallerTokenOptions.Scheme);
        // The guard rides the handler the JwtBearer build reads: with the host's JWT
        // bearer registered first, the stamp must land before that build, or the
        // validation client keeps the framework's redirect-following transport.
        var stamped = Assert.IsType<CredProxUserAgentHandler>(bearer.BackchannelHttpHandler);
        Assert.False(Assert.IsType<SocketsHttpHandler>(stamped.InnerHandler).AllowAutoRedirect);
        // The validation client must ride the stamped transport: without the guard
        // landing before JwtBearer's own build, Backchannel keeps the framework's.
        var built = typeof(System.Net.Http.HttpMessageInvoker)
            .GetField("_handler", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(bearer.Backchannel);
        Assert.Same(stamped, built);
    }
    // #12: a configured claim list replaces the defaults instead of extending them.
    [Fact]
    public void ConfiguredClaimNames_ReplaceTheDefaults()
    {
        var services = new ServiceCollection();
        services.AddCredProxCallerTokenAuthentication(
            new ConfigurationBuilder().AddInMemoryCollection([
                new KeyValuePair<string, string?>("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
                new KeyValuePair<string, string?>("CredProx:CallerToken:Audience", "api://credprox"),
                new KeyValuePair<string, string?>("CredProx:CallerToken:ClientClaimNames:0", "appid"),
            ]).Build());
        var options = services.BuildServiceProvider()
            .GetRequiredService<CallerTokenOptions>();
        Assert.Equal(["appid"], options.ClientClaimNames);
    }
    // #13: client ids match verbatim, not case-insensitively.
    [Fact]
    public void ClientIdMatching_IsOrdinal()
    {
        var config = Config(("CredProx:Callers:app-a:TokenClientIds:0", "ABC"));
        var secretSource = new ConfigurationSecretSource(config);
        var provider = new CallerRegistryProvider(
            new CallerBinder(config, new SecretAccessorFactory(secretSource), []),
            secretSource,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<CallerRegistryProvider>.Instance);
        var mapper = new DefaultCallerTokenMapper(provider, new CallerTokenOptions());
        var principal = new System.Security.Claims.ClaimsPrincipal(
            new System.Security.Claims.ClaimsIdentity(
                [new System.Security.Claims.Claim("azp", "abc")], "test"));
        Assert.Null(mapper.MapToken(principal));
    }
    // #10: a scalar caller key written as a block is refused, not bound as absent.
    [Fact]
    public void RouteWrittenAsBlock_IsRefused()
    {
        var config = Config(("CredProx:Callers:app-a:Operations:0:Route:0", "/v1/x"));
        var ex = Assert.Throws<Microsoft.Extensions.Options.OptionsValidationException>(
            () => new CallerBinder(
                config,
                new SecretAccessorFactory(new ConfigurationSecretSource(config)),
                []).Bind());
        Assert.Contains("Route", ex.Message, StringComparison.Ordinal);
    }
    // #15: the caller-key table comes from the validated snapshot, not live configuration.
    [Fact]
    public void KeyTable_ComesFromTheValidatedSnapshot()
    {
        var config = Config(
            ("CredProx:Callers:app-a:Keys:0:KeyId", "k1"),
            ("CredProx:Callers:app-a:Keys:0:KeyHash", Hash("secret")));
        var secretSource = new ConfigurationSecretSource(config);
        var provider = new CallerRegistryProvider(
            new CallerBinder(config, new SecretAccessorFactory(secretSource), []),
            secretSource,
            Microsoft.Extensions.Logging.Abstractions.NullLogger<CallerRegistryProvider>.Instance);
        var reloadable = (ReloadableMemoryConfigurationProvider)((Microsoft.Extensions.Configuration.ConfigurationRoot)config).Providers
            .OfType<ReloadableMemoryConfigurationProvider>().Single();
        // Live configuration gains a second key after the generation was validated; the
        // table is built from the validated snapshot, so it must not see k2.
        reloadable.Set("CredProx:Callers:app-a:Keys:1:KeyId", "k2");
        reloadable.Set("CredProx:Callers:app-a:Keys:1:KeyHash", Hash("other"));
        var contributor = new CallerKeyTableContributor(new SecretAccessorFactory(secretSource));
        var table = (CallerKeyTable)contributor.Contribute(provider.Current);
        Assert.Equal(["k1"], table.Entries.Select(e => e.KeyId).ToArray());
    }
}
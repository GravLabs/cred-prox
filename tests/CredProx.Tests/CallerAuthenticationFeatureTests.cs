using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The <see cref="Stage.AuthenticateCaller"/> feature: once
/// caller authentication is registered every proxied route requires an authenticated
/// caller unless the route opts out; a rejected request aborts with the 401 problem
/// document before any later stage runs, and the key value never appears in the response.
/// </summary>
public sealed class CallerAuthenticationFeatureTests
{
    private const string Key = "feature-test-key";

    [Fact]
    public async Task ValidKey_Succeeds_PublishesIdentityAndUser()
    {
        var context = Context(key: Key);

        await Feature(context).ApplyAsync(context, default);

        var state = context.Features.Get<CredProxRequestState>()!;
        Assert.False(state.IsAborted);
        Assert.Equal(new CallerIdentity("app-a", "k1"), context.Features.Get<CallerIdentity>());
        Assert.True(context.User.Identity!.IsAuthenticated);
    }

    [Fact]
    public async Task MissingKey_401Problem()
    {
        var context = Context(key: null);

        await Feature(context).ApplyAsync(context, default);

        AssertRejected(context);
    }

    [Fact]
    public async Task UnknownKey_401Problem_KeyValueNotLeaked()
    {
        var context = Context(key: "wrong-value-entirely");

        await Feature(context).ApplyAsync(context, default);

        AssertRejected(context);
        Assert.DoesNotContain("wrong-value-entirely", M4Contexts.ResponseBody(context));
    }

    [Fact]
    public async Task AnonymousRoute_SkipsAuthentication()
    {
        var context = Context(
            key: null,
            routeMetadata: new Dictionary<string, string>
            {
                [CredProxMetadata.Caller] = CallerAuthenticationFeature.AnonymousValue,
            });

        await Feature(context).ApplyAsync(context, default);

        var state = context.Features.Get<CredProxRequestState>()!;
        Assert.False(state.IsAborted);
        Assert.Null(context.Features.Get<CallerIdentity>());
    }

    [Fact]
    public async Task RouteMetadataOtherValue_StillRequiresCaller()
    {
        var context = Context(
            key: null,
            routeMetadata: new Dictionary<string, string> { [CredProxMetadata.Caller] = "anything-else" });

        await Feature(context).ApplyAsync(context, default);

        AssertRejected(context);
    }

    private static bool Aborted(DefaultHttpContext context) =>
        context.Features.Get<CredProxRequestState>()!.IsAborted;

    private static void AssertRejected(DefaultHttpContext context)
    {
        Assert.True(Aborted(context));
        Assert.Equal(401, context.Response.StatusCode);
        var body = M4Contexts.ResponseBody(context);
        Assert.Contains("application/problem+json", context.Response.ContentType);
        Assert.Contains("credprox.caller_unauthenticated", body);
    }

    private static CallerAuthenticationFeature Feature(DefaultHttpContext context) => new();

    [Fact]
    public async Task Scheme_AuthenticateAsync_ValidKey_Succeeds_AsTheBoundCaller()
    {
        // The scheme is product-registered for host integration; the success arm —
        // match found, caller identity carried — had no direct witness: every existing
        // test exercises the feature path or the refusals.
        var context = Context(Key);

        var result = await context.RequestServices
            .GetRequiredService<IAuthenticationService>()
            .AuthenticateAsync(context, CredProxAuth.CallerKeyScheme);

        Assert.True(result.Succeeded);
        Assert.Equal("app-a", result.Principal!.Identity!.Name);
    }

    private static DefaultHttpContext Context(
        string? key, Dictionary<string, string>? routeMetadata = null)
    {
        var context = M4Contexts.Create(out var proxyRequest, routeMetadata: routeMetadata);
        if (key is not null)
        {
            context.Request.Headers["X-CredProx-Key"] = key;
        }

        var entries = new Dictionary<string, string?>
        {
            ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
            ["CredProx:Callers:app-a:Keys:0:KeyHash"] =
                "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Key))).ToLowerInvariant(),
        };
        var config = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
        var secretSource = new ConfigurationSecretSource(config);
        var accessorFactory = new SecretAccessorFactory(secretSource);
        var registryProvider = new CallerRegistryProvider(
            new CallerBinder(config, accessorFactory, []),
            [new CallerKeyTableContributor(config, accessorFactory)],
            config,
            secretSource,
            NullLogger<CallerRegistryProvider>.Instance);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSingleton<ICallerStore>(new ConfigCallerStore(registryProvider, TimeProvider.System));
        services.AddAuthentication()
            .AddScheme<CallerKeyOptions, CallerKeyAuthenticationHandler>(
                CredProxAuth.CallerKeyScheme, _ => { });
        services.AddSingleton(registryProvider);
        services.AddCredProxCallerAuthenticator<CallerKeyAuthenticator>(config);
        context.RequestServices = services.BuildServiceProvider();
        return context;
    }

    [Fact]
    public async Task CarriedPrincipalClaimingCaller_DoesNotOutrankVerifiedIdentity()
    {
        // The contract publishes the caller identity once, in one shape. The
        // carried-principal branch appended the verified identity after a
        // principal the authenticator handed over untouched, so FindFirst
        // over HttpContext.User answered a carried credprox.caller claim
        // ahead of the registry-verified one — a host gating on the claim
        // value would read the caller-chosen identity (audit lead 2).
        var carried = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim(CallerIdentity.CallerClaimType, "other-caller"),
                new Claim(CallerIdentity.KeyIdClaimType, "forged-k"),
                new Claim("sub", "raw-credential-user"),
            ],
            authenticationType: "stub"));
        var context = CarryingContext(carried);

        await Feature(context).ApplyAsync(context, default);

        var state = context.Features.Get<CredProxRequestState>()!;
        Assert.False(state.IsAborted);
        Assert.Equal(
            new CallerIdentity("configured-a", "k1"),
            context.Features.Get<CallerIdentity>());
        // The claim reader must see the verified caller only (RED today:
        // FindFirst hits the carried "other-caller" first).
        Assert.Equal("configured-a", CallerIdentity.FromPrincipal(context.User)!.CallerId);
        Assert.Equal("k1", CallerIdentity.FromPrincipal(context.User)!.KeyId);
        var callerClaimCount = context.User
            .Claims.Count(claim => claim.Type == CallerIdentity.CallerClaimType);
        Assert.Equal(1, callerClaimCount);
        // The credential's own raw claims stay visible to host middleware.
        Assert.Equal("raw-credential-user", context.User.FindFirst("sub")?.Value);
    }

    [Fact]
    public async Task CarriedCallerClaimInAnotherCase_IsStrippedToo()
    {
        // FindFirst matches claim types ignoring case, so a carried "CredProx.Caller"
        // would still answer ahead of the verified identity if the strip were exact-case.
        var carried = new ClaimsPrincipal(new ClaimsIdentity(
            [
                new Claim("CredProx.Caller", "other-caller"),
                new Claim("CREDPROX.KEYID", "forged-k"),
                new Claim("Credprox.ClientId", "forged-client"),
            ],
            authenticationType: "stub"));
        var context = CarryingContext(carried);

        await Feature(context).ApplyAsync(context, default);

        Assert.Equal(new CallerIdentity("configured-a", "k1"), CallerIdentity.FromPrincipal(context.User));
        Assert.Equal(
            1,
            context.User.Claims.Count(claim =>
                string.Equals(claim.Type, CallerIdentity.CallerClaimType, StringComparison.OrdinalIgnoreCase)));
    }

    private static DefaultHttpContext CarryingContext(ClaimsPrincipal carried)
    {
        var context = M4Contexts.Create(out _);
        var entries = new Dictionary<string, string?>
        {
            ["CredProx:Callers:configured-a:Keys:0:KeyId"] = "k1",
            ["CredProx:Callers:configured-a:Keys:0:KeyHash"] =
                "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Key))).ToLowerInvariant(),
        };
        var config = new ConfigurationBuilder().AddInMemoryCollection(entries).Build();
        var secretSource = new ConfigurationSecretSource(config);
        var accessorFactory = new SecretAccessorFactory(secretSource);
        var registryProvider = new CallerRegistryProvider(
            new CallerBinder(config, accessorFactory, []),
            [new CallerKeyTableContributor(config, accessorFactory)],
            config,
            secretSource,
            NullLogger<CallerRegistryProvider>.Instance);

        var services = new ServiceCollection();
        services.AddLogging();
        services.AddOptions();
        services.AddSingleton(registryProvider);
        services.AddSingleton<ICallerAuthenticator>(new CarriedClaimStub(carried));
        context.RequestServices = services.BuildServiceProvider();
        return context;
    }

    /// <summary>
    /// A stub authenticator in the shipped bearer-passthrough shape: an
    /// authenticated identity plus the credential's own principal, which it
    /// hands over already carrying CredProx caller claims.
    /// </summary>
    private sealed class CarriedClaimStub(ClaimsPrincipal carried) : ICallerAuthenticator
    {
        public string CredentialRequirementHint => "a stub credential";

        public ValueTask<CallerAuthenticationResult> AuthenticateAsync(
            HttpContext context, CancellationToken cancellationToken) =>
            ValueTask.FromResult(CallerAuthenticationResult.Authenticated(
                new CallerIdentity("configured-a", "k1"),
                principal: carried));
    }
}

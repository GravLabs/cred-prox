using System.Net.Http;
using CredProx;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// outcome A: the caller-token options surface and its registration. The
/// validation layer is the stock JWT bearer handler under a CredProx scheme name, configured
/// from <c>CredProx:CallerToken</c>; like CallerAuth a typo here fails closed —
/// silently validating against the wrong issuer or audience is the worst shape of it.
/// </summary>
public sealed class CallerTokenOptionsTests
{
    private static IConfiguration Config(params KeyValuePair<string, string?>[] rows) =>
        new ConfigurationBuilder().AddInMemoryCollection(rows).Build();

    private static KeyValuePair<string, string?> Row(string key, string? value) =>
        new(key, value);

    private static IConfiguration ValidConfig() => Config(
        Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
        Row("CredProx:CallerToken:Audience", "api://credprox"));

    [Fact]
    public async Task TokenScheme_RegistersJwtBearerHandler_UnderTheCredProxSchemeName()
    {
        // Swap-point contract: validation is the framework handler under a
        // CredProx scheme name. Replace the scheme, keep everything above it.
        var services = new ServiceCollection();
        services.AddCredProxCallerTokenAuthentication(ValidConfig());
        using var provider = services.BuildServiceProvider();

        var scheme = await provider
            .GetRequiredService<IAuthenticationSchemeProvider>()
            .GetSchemeAsync(CallerTokenOptions.Scheme);

        Assert.NotNull(scheme);
        Assert.Equal(typeof(JwtBearerHandler), scheme.HandlerType);
    }

    [Fact]
    public void TokenScheme_CarriesAuthorityAndAudience_ToTheBearerOptions()
    {
        var services = new ServiceCollection();
        services.AddCredProxCallerTokenAuthentication(ValidConfig());
        using var provider = services.BuildServiceProvider();

        var bearer = provider
            .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(CallerTokenOptions.Scheme);

        Assert.Equal("https://login.microsoftonline.com/tenant-id/v2.0", bearer.Authority);
        Assert.Equal("api://credprox", bearer.Audience);
    }
    [Fact]
    public void TokenScheme_BackchannelHandler_NeverFollowsRedirects()
    {
        // security finding: discovery and the JWKS fetch ride this backchannel,
        // and a redirect there hands the validation path another host's key set. The
        // post-configure decision ships a primary that refuses redirects when the
        // host supplied none, carrying CredProx's own User-Agent stamp on top (product
        // bug ); a host handler is kept and wrapped — see
        // CallerTokenBackchannelTests.
        var services = new ServiceCollection();
        services.AddCredProxCallerTokenAuthentication(ValidConfig());
        using var provider = services.BuildServiceProvider();
        var bearer = provider
            .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(CallerTokenOptions.Scheme);
        var userAgent = Assert.IsType<CredProxUserAgentHandler>(bearer.BackchannelHttpHandler);
        var primary = Assert.IsType<SocketsHttpHandler>(userAgent.InnerHandler);
        Assert.False(primary.AllowAutoRedirect);
    }

    [Fact]
    public void RequireHttpsMetadata_DefaultsToTrue()
    {
        // The real-world default pins both halves: unset stays https-required, and the
        // bearer options actually carry the CredProx default (not the handler's own).
        var services = new ServiceCollection();
        services.AddCredProxCallerTokenAuthentication(ValidConfig());
        using var provider = services.BuildServiceProvider();

        var bearer = provider
            .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(CallerTokenOptions.Scheme);

        Assert.True(bearer.RequireHttpsMetadata);
    }

    [Fact]
    public void RequireHttpsMetadata_OfflineSetting_FlowsToBearerOptions()
    {
        // The offline-stub key: an http issuer stub is met by configuration in
        // the Development environment, not by PostConfigure code in the host.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "http://localhost:8085"),
            Row("CredProx:CallerToken:Audience", "credprox-agent-api"),
            Row("CredProx:CallerToken:RequireHttpsMetadata", "false"));
        services.AddCredProxCallerTokenAuthentication(config);
        using var provider = services.BuildServiceProvider();

        var bearer = provider
            .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(CallerTokenOptions.Scheme);

        Assert.False(bearer.RequireHttpsMetadata);
    }

    [Fact]
    public void RequireHttpsMetadata_OfflineSetting_WithLoopbackIPv6Authority_IsAccepted()
    {
        // The accepted arm of the fail-closed rule: the opt-out holds for an
        // http Authority on any loopback host — here the bracketed IPv6 literal, the
        // host shape a plain TCP listener picks when v6 binds first.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "http://[::1]:8085"),
            Row("CredProx:CallerToken:Audience", "credprox-agent-api"),
            Row("CredProx:CallerToken:RequireHttpsMetadata", "false"));
        services.AddCredProxCallerTokenAuthentication(config);
        using var provider = services.BuildServiceProvider();

        var bearer = provider
            .GetRequiredService<IOptionsMonitor<JwtBearerOptions>>()
            .Get(CallerTokenOptions.Scheme);

        Assert.False(bearer.RequireHttpsMetadata);
    }

    [Fact]
    public void RequireHttpsMetadata_OfflineSetting_WithNonLoopbackAuthority_FailsRegistration()
    {
        // The refused arm — the accident the rule exists to refuse: the Development
        // setting copied into a config whose Authority is the real issuer. https changes
        // nothing here; the opt-out is loopback-only, and the refusal names both keys.
        var ex = Assert.Throws<OptionsValidationException>(
            () => new ServiceCollection()
                .AddCredProxCallerTokenAuthentication(Config(
                    Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
                    Row("CredProx:CallerToken:Audience", "api://credprox"),
                    Row("CredProx:CallerToken:RequireHttpsMetadata", "false"))));

        Assert.Contains(nameof(CallerTokenOptions.RequireHttpsMetadata), ex.Message, StringComparison.Ordinal);
        Assert.Contains(nameof(CallerTokenOptions.Authority), ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void MissingAuthority_FailsRegistration()
    {
        // A token scheme without an authority validates against nothing pinned — refuse.
        var services = new ServiceCollection();
        var config = Config(Row("CredProx:CallerToken:Audience", "api://credprox"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        Assert.Contains(ex.Failures, f => f.Contains("Authority", StringComparison.Ordinal));
    }

    [Fact]
    public void MissingAudience_FailsRegistration()
    {
        var services = new ServiceCollection();
        var config = Config(Row(
            "CredProx:CallerToken:Authority",
            "https://login.microsoftonline.com/tenant-id/v2.0"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        Assert.Contains(ex.Failures, f => f.Contains("Audience", StringComparison.Ordinal));
    }

    [Fact]
    public void TwoProblems_AreBothReportedInOneRefusal()
    {
        // A missing Audience and an unusable MaxTokenAge are refused together, each with
        // its own message, so the operator fixes the section in one pass.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
            Row("CredProx:CallerToken:MaxTokenAge", "15.00:00:00"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        Assert.Equal(
            [
                "The CallerToken section requires 'Audience' — a caller token minted for any other API "
                    + "would otherwise pass.",
                "The CallerToken section sets 'MaxTokenAge' to '15.00:00:00', which is not a usable maximum "
                    + "token age — it must be greater than zero and less than 24 h. Write the value as "
                    + "d.HH:mm:ss; a bare number is read as days, so 15 minutes is '00:15:00'.",
            ],
            ex.Failures);
    }

    [Fact]
    public void MissingAuthority_UnderTheOfflineOptOut_IsReportedOnce()
    {
        // The opt-out check reads the Authority; with none set, the missing-Authority
        // failure already says what to fix, so no second message about the same key.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Audience", "api://credprox"),
            Row("CredProx:CallerToken:RequireHttpsMetadata", "false"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        var failure = Assert.Single(ex.Failures);
        Assert.StartsWith("The CallerToken section requires 'Authority'", failure, StringComparison.Ordinal);
    }

    [Fact]
    public void UnknownKey_FailsRegistration_NamingTheKey()
    {
        // shape: "Audiencee" must not silently keep the (refused) default — the whole
        // point of the fail-closed CallerAuth precedent applied to the new section.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
            Row("CredProx:CallerToken:Audience", "api://credprox"),
            Row("CredProx:CallerToken:Audiencee", "api://typo"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        // Full text: the unknown key named AND the known-key guidance — half a message
        // reads like a different mistake.
        var failure = Assert.Single(ex.Failures);
        Assert.Equal(
            "The 'CredProx:CallerToken' section declares the unknown configuration key 'Audiencee' under "
                + "'CredProx:CallerToken'. Known keys at that level: Audience, Authority, ClientClaimNames, "
                + "MaxTokenAge, RequireHttpsMetadata, ScopeClaimNames. An unknown key is ignored by the binder, "
                + "which would silently drop the setting it was meant to control — fix the spelling or remove "
                + "the key.",
            failure);
    }

    [Fact]
    public void SeveralUnknownKeys_AreAllReportedAtOnce_WithoutTheirValues()
    {
        // One refusal names every unknown key, so the operator fixes the section in one
        // pass; only key paths appear, never the values written under them.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
            Row("CredProx:CallerToken:Audience", "api://credprox"),
            Row("CredProx:CallerToken:Audiencee", "value-must-not-leak-1"),
            Row("CredProx:CallerToken:ForwardDefault", "value-must-not-leak-2"),
            Row("CredProx:CallerToken:Authority:Foo", "value-must-not-leak-3"),
            Row("CredProx:CallerToken:ClientClaimNames:primary", "value-must-not-leak-4"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        Assert.Equal(4, ex.Failures.Count());
        Assert.Contains(ex.Failures, f => f.Contains("unknown configuration key 'Audiencee'", StringComparison.Ordinal));

        // An authentication base member is set in code, never from this section.
        Assert.Contains(ex.Failures, f => f.Contains("unknown configuration key 'ForwardDefault'", StringComparison.Ordinal));
        Assert.Contains(ex.Failures, f => f.Contains("nested block under 'Authority'", StringComparison.Ordinal));
        Assert.Contains(ex.Failures, f => f.Contains("'ClientClaimNames:primary' inside the list", StringComparison.Ordinal));
        Assert.DoesNotContain("value-must-not-leak", ex.Message, StringComparison.Ordinal);
        Assert.All(ex.Failures, f => Assert.DoesNotContain("value-must-not-leak", f, StringComparison.Ordinal));
    }

    [Fact]
    public void MaxTokenAge_BareNumber_RefusesRegistration_NamingTheFormat()
    {
        // D-F3 (verdict D): a bare '15' binds as 15 DAYS (TimeSpan's default numeric
        // format is days) — the limit was silently ~1440x wider than the operator meant.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
            Row("CredProx:CallerToken:Audience", "api://credprox"),
            Row("CredProx:CallerToken:MaxTokenAge", "15"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        // The shared TimeSpan rule refuses the bare number before the value validator runs.
        Assert.Contains(
            ex.Failures,
            f => f.Contains("'MaxTokenAge'", StringComparison.Ordinal)
                && f.Contains("'15'", StringComparison.Ordinal)
                && f.Contains("a bare number is read as days", StringComparison.Ordinal));
    }

    [Fact]
    public void MaxTokenAge_NonPositive_RefusesRegistration()
    {
        // A negative limit 401s every caller token forever behind a generic detail;
        // zero is the same lockout without the typo. Refused at registration like the
        // unknown-key/garbage family already is (D-F3).
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
            Row("CredProx:CallerToken:Audience", "api://credprox"),
            Row("CredProx:CallerToken:MaxTokenAge", "-00:15:00"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        Assert.Contains(ex.Failures, f => f.Contains("MaxTokenAge", StringComparison.Ordinal));
    }

    [Fact]
    public void MaxTokenAge_Exactly24Hours_RefusesRegistration()
    {
        // The upper gate at its exact boundary: 24 h is refused, below stays legal.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
            Row("CredProx:CallerToken:Audience", "api://credprox"),
            Row("CredProx:CallerToken:MaxTokenAge", "24:00:00"));

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerTokenAuthentication(config));

        Assert.Contains(ex.Failures, f => f.Contains("MaxTokenAge", StringComparison.Ordinal));
    }

    [Fact]
    public void MaxTokenAge_JustUnder24Hours_Registers()
    {
        // Control for the boundary: the largest legal value still binds.
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
            Row("CredProx:CallerToken:Audience", "api://credprox"),
            Row("CredProx:CallerToken:MaxTokenAge", "23:59:59"));

        services.AddCredProxCallerTokenAuthentication(config);
    }

    [Fact]
    public void DefaultClaimNames_AzpThenAppid_AndRolesThenScp()
    {
        // v2 tokens carry azp/roles; v1 tokens carry appid. The defaults are the Entra
        // shapes; the lists exist so another OIDC issuer can be met without code.
        var services = new ServiceCollection();
        services.AddCredProxCallerTokenAuthentication(ValidConfig());
        using var provider = services.BuildServiceProvider();

        var options = provider.GetRequiredService<CallerTokenOptions>();

        Assert.Equal(["azp", "appid"], options.ClientClaimNames);
        // Raw names only: the caller-token scheme sets MapInboundClaims =
        // false, so the stock handler never renames roles/scp to the long claim types and
        // the mapped URIs would match nothing on any real token.
        Assert.Equal(["roles", "scp"], options.ScopeClaimNames);
    }

    [Fact]
    public void MaxTokenAge_BindsFromConfig()
    {
        var services = new ServiceCollection();
        var config = Config(
            Row("CredProx:CallerToken:Authority", "https://login.microsoftonline.com/tenant-id/v2.0"),
            Row("CredProx:CallerToken:Audience", "api://credprox"),
            Row("CredProx:CallerToken:MaxTokenAge", "00:15:00"));
        services.AddCredProxCallerTokenAuthentication(config);
        using var provider = services.BuildServiceProvider();

        Assert.Equal(TimeSpan.FromMinutes(15), provider.GetRequiredService<CallerTokenOptions>().MaxTokenAge);
    }

    [Fact]
    public async Task CallerPolicy_ListsBothCallerSchemes_EitherAuthenticates()
    {
        // The single caller policy must name both schemes so a middleware-fronted host
        // authenticates a bearer token or a caller key alike. An unregistered scheme is
        // AuthenticateResult.NoResult, not a throw — so naming both is safe everywhere.
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["CredProx:Callers:app-a:Keys:0:KeyId"] = "k1",
            ["CredProx:Callers:app-a:Keys:0:KeyHash"] = "sha256:" + new string('a', 64),
            ["CredProx:CallerToken:Authority"] = "https://login.microsoftonline.com/tenant-id/v2.0",
            ["CredProx:CallerToken:Audience"] = "api://credprox",
        }).Build();
        var services = new ServiceCollection();
        services.AddCredProxConfigurationSecrets(config);
        services.AddCredProxCallerAuthentication(config);
        services.AddCredProxCallerTokenAuthentication(config);
        using var provider = services.BuildServiceProvider();

        var policy = await provider
            .GetRequiredService<IAuthorizationPolicyProvider>()
            .GetPolicyAsync(CredProxAuth.CallerPolicy);

        Assert.NotNull(policy);
        Assert.Contains(CredProxAuth.CallerKeyScheme, policy.AuthenticationSchemes);
        Assert.Contains(CallerTokenOptions.Scheme, policy.AuthenticationSchemes);
    }
}

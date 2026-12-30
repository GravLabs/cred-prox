using CredProx;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// <c>CredProx:CallerAuth</c> binding: an unknown key here must fail closed at
/// registration. A typo (e.g. <c>Header</c> for <c>HeaderName</c>) would otherwise leave
/// the default header configured while the host believes it set another — header hygiene
/// would strip the wrong header and the caller key could reach the upstream.
/// </summary>
public sealed class CallerAuthOptionsTests
{
    [Fact]
    public void UnknownKey_FailsRegistration_NamingTheKey()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["CredProx:CallerAuth:Header"] = "X-App-Key",
        }).Build();

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerAuthentication(config));

        // Full text: the unknown key must be named AND the guidance sentence survive —
        // half the message reads like a different mistake and wastes the operator's time.
        var failure = Assert.Single(ex.Failures);
        Assert.Equal(
            "The 'CredProx:CallerAuth' section declares the unknown configuration key 'Header' under "
                + "'CredProx:CallerAuth'. Known keys at that level: HeaderName. An unknown key is ignored "
                + "by the binder, which would silently drop the setting it was meant to control — fix the "
                + "spelling or remove the key.",
            failure);
    }

    [Fact]
    public void SeveralUnknownKeys_AreAllReportedAtOnce_WithoutTheirValues()
    {
        // The shared unknown-key rule reports every problem in one refusal, so an operator
        // fixes the section in one pass. A value written under a mistyped key may be the
        // caller key itself; only key paths may appear in the message.
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["CredProx:CallerAuth:Header"] = "value-must-not-leak-1",
            ["CredProx:CallerAuth:ClaimsIssuer"] = "value-must-not-leak-2",
            ["CredProx:CallerAuth:HeaderName:Foo"] = "value-must-not-leak-3",
        }).Build();

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerAuthentication(config));

        Assert.Equal(3, ex.Failures.Count());
        Assert.Contains(ex.Failures, f => f.Contains("unknown configuration key 'Header'", StringComparison.Ordinal));

        // An authentication base member is set in code, never from this section.
        Assert.Contains(ex.Failures, f => f.Contains("unknown configuration key 'ClaimsIssuer'", StringComparison.Ordinal));
        Assert.Contains(ex.Failures, f => f.Contains("nested block under 'HeaderName'", StringComparison.Ordinal));
        Assert.DoesNotContain("value-must-not-leak", ex.Message, StringComparison.Ordinal);
        Assert.All(ex.Failures, f => Assert.DoesNotContain("value-must-not-leak", f, StringComparison.Ordinal));
    }

    [Fact]
    public void NestedHeaderName_FailsRegistration()
    {
        // CallerAuth:HeaderName:Foo would bind HeaderName to null and silently keep the
        // default header - the same leak shape as a typo, so it must refuse too.
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["CredProx:CallerAuth:HeaderName:Foo"] = "X-App-Key",
        }).Build();

        var ex = Assert.Throws<OptionsValidationException>(
            () => services.AddCredProxCallerAuthentication(config));

        Assert.Contains(ex.Failures, f => f.Contains("nested block under 'HeaderName'", StringComparison.Ordinal));
    }

    [Fact]
    public void KnownKey_AnyCase_Registers()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["CredProx:CallerAuth:headername"] = "X-App-Key",
        }).Build();

        services.AddCredProxCallerAuthentication(config);

        var options = services.BuildServiceProvider().GetRequiredService<CallerKeyOptions>();
        Assert.Equal("X-App-Key", options.HeaderName);
    }

    [Fact]
    public void EmptySection_RegistersWithDefaults()
    {
        var services = new ServiceCollection();
        var config = new ConfigurationBuilder().AddInMemoryCollection([]).Build();

        services.AddCredProxCallerAuthentication(config);

        var options = services.BuildServiceProvider().GetRequiredService<CallerKeyOptions>();
        Assert.Equal("X-CredProx-Key", options.HeaderName);
    }
}

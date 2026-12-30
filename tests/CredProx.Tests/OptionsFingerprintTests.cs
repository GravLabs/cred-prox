using System.Net;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The token-cache fingerprint covers every option that decides which token the vendor
/// issues or whom it belongs to, so a reload changing any of them lands on a new cache
/// key; and its fields are length-prefixed, so two different configurations cannot
/// produce the same fingerprint by moving a separator between fields.
/// </summary>
public sealed class OptionsFingerprintTests
{
    private static OAuthClientCredentialsOptions OAuth() => new()
    {
        TokenEndpoint = "https://vendor.example/token",
        ClientId = "cid",
        ClientSecret = "secret:cid-secret",
        Scope = "read",
        Audience = "api://one",
        Connection = "mtls-a",
    };

    private static TokenExchangeOptions Exchange() => new()
    {
        Authority = "https://idp-a.example",
        Issuer = "https://idp-a.example",
        JwksUri = "https://idp-a.example/jwks",
        InboundAudience = "proxy",
        SubjectClaim = "sub",
        TokenEndpoint = "https://vendor.example/token",
        ClientId = "cid",
        ClientSecret = "secret:cid-secret",
        Scope = "read",
        RequestedAudience = "api://one",
        Act = "proxy",
    };

    private static JwtAssertionOptions Assertion() => new()
    {
        SigningKey = "secret:key-a",
        Issuer = "iss",
        Subject = "sub",
        Audience = "aud",
        TokenEndpoint = "https://vendor.example/token",
        ClientId = "cid",
        Scope = "read",
        Exchange = JwtAssertionExchange.ClientAssertion,
    };

    private static LoginExchangeOptions Login() => new()
    {
        LoginEndpoint = "https://vendor.example/login",
        Form = new LoginExchangeCredentials { User = "alice", Password = "secret:alice-pw" },
    };

    public static TheoryData<string> OAuthFields() => new() { "Audience", "Connection", "ClientSecret" };

    [Theory]
    [MemberData(nameof(OAuthFields))]
    public void OAuth_ChangedField_ChangesFingerprint(string field)
    {
        var changed = OAuth();
        switch (field)
        {
            case "Audience": changed.Audience = "api://two"; break;
            case "Connection": changed.Connection = "mtls-b"; break;
            case "ClientSecret": changed.ClientSecret = "secret:other-secret"; break;
        }

        Assert.NotEqual(
            OAuthClientCredentialsProvider.Fingerprint(OAuth()),
            OAuthClientCredentialsProvider.Fingerprint(changed));
    }

    public static TheoryData<string> ExchangeFields() =>
        new() { "Scope", "Authority", "JwksUri", "InboundAudience", "SubjectClaim", "Act", "ClientSecret" };

    [Theory]
    [MemberData(nameof(ExchangeFields))]
    public void TokenExchange_ChangedField_ChangesFingerprint(string field)
    {
        var changed = Exchange();
        switch (field)
        {
            case "Scope": changed.Scope = "read write"; break;
            case "Authority": changed.Authority = "https://idp-b.example"; break;
            case "JwksUri": changed.JwksUri = "https://idp-b.example/jwks"; break;
            case "InboundAudience": changed.InboundAudience = "other"; break;
            case "SubjectClaim": changed.SubjectClaim = "email"; break;
            case "Act": changed.Act = "someone-else"; break;
            case "ClientSecret": changed.ClientSecret = "secret:other-secret"; break;
        }

        Assert.NotEqual(
            TokenExchangeProvider.Fingerprint(Exchange()),
            TokenExchangeProvider.Fingerprint(changed));
    }

    public static TheoryData<string> AssertionFields() => new() { "ClientId", "SigningKey", "Exchange" };

    [Theory]
    [MemberData(nameof(AssertionFields))]
    public void JwtAssertion_ChangedField_ChangesFingerprint(string field)
    {
        var changed = Assertion();
        switch (field)
        {
            case "ClientId": changed.ClientId = "other-client"; break;
            case "SigningKey": changed.SigningKey = "secret:key-b"; break;
            case "Exchange": changed.Exchange = JwtAssertionExchange.JwtBearerGrant; break;
        }

        Assert.NotEqual(
            JwtAssertionProvider.Fingerprint(Assertion()),
            JwtAssertionProvider.Fingerprint(changed));
    }

    public static TheoryData<string> LoginFields() => new() { "FormUser", "FormPassword", "BasicInsteadOfForm" };

    [Theory]
    [MemberData(nameof(LoginFields))]
    public void LoginExchange_ChangedField_ChangesFingerprint(string field)
    {
        var changed = Login();
        switch (field)
        {
            case "FormUser": changed.Form!.User = "bob"; break;
            case "FormPassword": changed.Form!.Password = "secret:bob-pw"; break;
            case "BasicInsteadOfForm":
                changed.Basic = changed.Form;
                changed.Form = null;
                break;
        }

        Assert.NotEqual(
            LoginExchangeProvider.Fingerprint(Login()),
            LoginExchangeProvider.Fingerprint(changed));
    }

    [Fact]
    public void LiteralSecrets_DoNotReachTheFingerprint()
    {
        // A distributed cache stores the fingerprint; a weak literal must not be
        // recoverable from it, so two different literals give the same fingerprint.
        var oauthA = OAuth();
        oauthA.ClientSecret = "hunter2";
        var oauthB = OAuth();
        oauthB.ClientSecret = "password1";
        Assert.Equal(OAuthClientCredentialsProvider.Fingerprint(oauthA), OAuthClientCredentialsProvider.Fingerprint(oauthB));

        var exchangeA = Exchange();
        exchangeA.ClientSecret = "hunter2";
        var exchangeB = Exchange();
        exchangeB.ClientSecret = "password1";
        Assert.Equal(TokenExchangeProvider.Fingerprint(exchangeA), TokenExchangeProvider.Fingerprint(exchangeB));

        var assertionA = Assertion();
        assertionA.SigningKey = "-----BEGIN PRIVATE KEY-----A";
        var assertionB = Assertion();
        assertionB.SigningKey = "-----BEGIN PRIVATE KEY-----B";
        Assert.Equal(JwtAssertionProvider.Fingerprint(assertionA), JwtAssertionProvider.Fingerprint(assertionB));

        var loginA = Login();
        loginA.Form!.Password = "hunter2";
        var loginB = Login();
        loginB.Form!.Password = "password1";
        Assert.Equal(LoginExchangeProvider.Fingerprint(loginA), LoginExchangeProvider.Fingerprint(loginB));
    }

    [Fact]
    public void SecretField_KeepsReferencesAndHidesLiterals()
    {
        Assert.Null(OptionsFingerprint.SecretField(null));
        Assert.Equal("secret:pw", OptionsFingerprint.SecretField("secret:pw"));
        Assert.Equal("literal", OptionsFingerprint.SecretField("hunter2"));

        // A template keeps its reference names and drops the literal text around them.
        var templated = OptionsFingerprint.SecretField("pre-hunter2-{secret:pw-{partition}}-post");
        Assert.Equal("template:14:pw-{partition}", templated);
        Assert.DoesNotContain("hunter2", templated, StringComparison.Ordinal);
        Assert.NotEqual(templated, OptionsFingerprint.SecretField("{secret:other}"));
    }

    [Fact]
    public void SameOptions_SameFingerprint()
    {
        Assert.Equal(OAuthClientCredentialsProvider.Fingerprint(OAuth()), OAuthClientCredentialsProvider.Fingerprint(OAuth()));
        Assert.Equal(TokenExchangeProvider.Fingerprint(Exchange()), TokenExchangeProvider.Fingerprint(Exchange()));
        Assert.Equal(JwtAssertionProvider.Fingerprint(Assertion()), JwtAssertionProvider.Fingerprint(Assertion()));
        Assert.Equal(LoginExchangeProvider.Fingerprint(Login()), LoginExchangeProvider.Fingerprint(Login()));
    }

    [Fact]
    public void SeparatorShift_DoesNotCollide()
    {
        // Under a "|" join both read "https://vendor.example/token|a|b|c".
        var first = new OAuthClientCredentialsOptions
        {
            TokenEndpoint = "https://vendor.example/token",
            ClientId = "a|b",
            Scope = "c",
        };
        var second = new OAuthClientCredentialsOptions
        {
            TokenEndpoint = "https://vendor.example/token",
            ClientId = "a",
            Scope = "b|c",
        };

        Assert.NotEqual(
            OAuthClientCredentialsProvider.Fingerprint(first),
            OAuthClientCredentialsProvider.Fingerprint(second));
    }

    [Fact]
    public void Compute_DistinguishesBoundariesAndNull()
    {
        Assert.NotEqual(OptionsFingerprint.Compute("ab", "c"), OptionsFingerprint.Compute("a", "bc"));
        Assert.NotEqual(OptionsFingerprint.Compute("abc"), OptionsFingerprint.Compute("a", "bc"));
        Assert.NotEqual(OptionsFingerprint.Compute((string?)null), OptionsFingerprint.Compute(string.Empty));
        Assert.Equal(32, OptionsFingerprint.Compute("x").Length);
    }

    [Fact]
    public async Task OAuth_ReloadChangingAudience_Refetches()
    {
        var calls = 0;
        var handler = new StubHttpHandler((_, _) =>
        {
            var n = Interlocked.Increment(ref calls);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    $$"""{"access_token":"tok{{n}}","expires_in":3600}""", Encoding.UTF8, "application/json"),
            };
        });
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), new FakeTimeProvider());
        var secrets = TestSecrets.AccessorFor(
            new() { ["ClientSecret"] = "secret:cid-secret" },
            new() { ["cid-secret"] = "s3cret" });
        var context = new CredentialRequestContext { CredentialName = "cred" };

        var provider = new OAuthClientCredentialsProvider(cache, new StubHttpClientFactory(handler), new FakeTimeProvider());
        var broad = OAuth();
        broad.Connection = null;
        var first = await provider.GetCredentialAsync(broad, secrets, context, default);

        var narrowed = OAuth();
        narrowed.Connection = null;
        narrowed.Audience = "api://narrow";
        var second = await provider.GetCredentialAsync(narrowed, secrets, context, default);

        Assert.Equal(2, calls);
        Assert.NotEqual(first, second);
    }

    [Fact]
    public void BoundFingerprint_IsComputedOncePerOptionsInstance_AndAfreshForANewOne()
    {
        var calls = 0;
        string Compute(OAuthClientCredentialsOptions o)
        {
            calls++;
            return OAuthClientCredentialsProvider.Fingerprint(o);
        }

        var bound = OAuth();
        var first = OptionsFingerprint.ForBound(bound, Compute);
        var again = OptionsFingerprint.ForBound(bound, Compute);
        Assert.Equal(1, calls);
        Assert.Same(first, again);

        // A reload binds a new instance; changed options get a new fingerprint.
        var reloaded = OAuth();
        reloaded.Scope = "write";
        var changed = OptionsFingerprint.ForBound(reloaded, Compute);
        Assert.Equal(2, calls);
        Assert.NotEqual(first, changed);
        Assert.Equal(OAuthClientCredentialsProvider.Fingerprint(reloaded), changed);
    }
}

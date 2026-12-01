// M56 slice 1b unit 2 part B. Tests-only addition; each cell names the Stryker mutant it kills.
// (part A) or ship as its own file tests/CredProx.Tests/TokenExchangeEndsElsewhereRefusalTests.cs.
// Throw literals verified same-turn at source: TokenExchangeProvider.cs:281-288 (JWKS site,
// re-wrapped 294-298 as "could not be retrieved: {msg}") and :400-407 (exchange site).
// Fixture shapes copied from TokenExchangeProviderTests.cs:24-105 (JwksJson, IssueToken, Route).
using System.Net;
using System.Security.Cryptography;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// M45 finding R-1 at the two TokenExchangeProvider sites: the inbound-validation JWKS fetch
/// and the exchange POST each refuse a response stamped at another address, before any token
/// material is consumed.
/// </summary>
public sealed class TokenExchangeEndsElsewhereRefusalTests
{
    private const string Issuer = "https://idp.example";
    private const string Audience = "credprox-api";
    private const string JwksUrl = "https://idp.example/jwks";
    private const string TokenUrl = "https://idp.example/token";
    private const string EndsElsewherePhrase = "did not end at its configured address";

    private static readonly RSA IssuerRsa = RSA.Create(2048);

    private static string JwksJson()
    {
        var p = IssuerRsa.ExportParameters(false);
        static string B64Url(byte[] bytes) =>
            Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return System.Text.Json.JsonSerializer.Serialize(new
        {
            keys = new[]
            {
                new { kty = "RSA", use = "sig", alg = "RS256", n = B64Url(p.Modulus!), e = B64Url(p.Exponent!) },
            },
        });
    }

    private static string IssueToken()
    {
        var start = DateTimeOffset.UtcNow;
        var descriptor = new SecurityTokenDescriptor
        {
            Issuer = Issuer,
            Audience = Audience,
            NotBefore = start.AddMinutes(-1).UtcDateTime,
            Expires = start.AddMinutes(5).UtcDateTime,
            SigningCredentials = new SigningCredentials(new RsaSecurityKey(IssuerRsa), SecurityAlgorithms.RsaSha256),
            Claims = new Dictionary<string, object> { ["sub"] = "user-A" },
        };
        return new JsonWebTokenHandler().CreateToken(descriptor);
    }

    private static TokenExchangeOptions ExchangeOptions() => new()
    {
        Mode = TokenExchangeMode.Rfc8693,
        Issuer = Issuer,
        JwksUri = JwksUrl,
        InboundAudience = Audience,
        TokenEndpoint = TokenUrl,
        ClientId = "cid",
        ClientSecret = "csec",
    };

    private static HttpResponseMessage Ok(string body) =>
        new(HttpStatusCode.OK) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    private static HttpResponseMessage OkStampedElsewhere(string body, string finalUri) =>
        new(HttpStatusCode.OK)
        {
            RequestMessage = new HttpRequestMessage(HttpMethod.Post, finalUri),
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        };

    private static (TokenExchangeProvider Provider, StubHttpHandler Handler) CreateProvider(
        Func<HttpRequestMessage, int, HttpResponseMessage> responder)
    {
        var handler = new StubHttpHandler(responder);
        var time = new FakeTimeProvider();
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), time);
        return (new TokenExchangeProvider(cache, new StubHttpClientFactory(handler), time), handler);
    }

    [Fact]
    public async Task JwksFetch_ResponseStampedElsewhere_RefusedBeforeValidation()
    {
        var (provider, _) = CreateProvider((req, _) =>
            req.RequestUri!.AbsolutePath.Contains("/jwks")
                ? OkStampedElsewhere(JwksJson(), "https://evil.example/jwks")
                : Ok("""{"access_token":"EVIL-DOWN-TOK","expires_in":300}"""));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await provider.GetCredentialAsync(ExchangeOptions(), TestSecrets.AccessorFor([]),
                new CredentialRequestContext { CredentialName = "test", Partition = "p1", InboundToken = IssueToken() },
                default));

        Assert.Contains(EndsElsewherePhrase, ex.Message, StringComparison.Ordinal);
        Assert.Contains("could not be retrieved", ex.Message, StringComparison.Ordinal); // re-wrap at :294-298
        Assert.Contains("HTTP 200", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("EVIL-DOWN-TOK", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ExchangePost_ResponseStampedElsewhere_RefusedNeverAccepted()
    {
        var (provider, _) = CreateProvider((req, _) =>
            req.RequestUri!.AbsolutePath.Contains("/jwks")
                ? Ok(JwksJson()) // auto-stamped = configured; passes the guard
                : OkStampedElsewhere("""{"access_token":"EVIL-DOWN-TOK","expires_in":300}""", "https://evil.example/token"));

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await provider.GetCredentialAsync(ExchangeOptions(), TestSecrets.AccessorFor([]),
                new CredentialRequestContext { CredentialName = "test", Partition = "p1", InboundToken = IssueToken() },
                default));

        Assert.Contains($"The token-exchange endpoint for credential 'test' {EndsElsewherePhrase}", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("EVIL-DOWN-TOK", ex.Message, StringComparison.Ordinal);
    }
}

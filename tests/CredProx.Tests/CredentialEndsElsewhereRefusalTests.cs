// M56 slice 1b unit 2 part A. Tests-only addition; each cell names the Stryker mutant it kills.
// Drives the R-1 ends-elsewhere THROW itself (the IdentityRedirectGuard/CredProxRedirectGuard
// EndsElsewhere term) at provider level. Provenance: throw literals read at source
// (JwtAssertionProvider.cs:187-195 verified; OAuth/LoginExchange literals per ledger).
// Stub shape PROVEN reachable: StubHttpHandler.SendAsync keeps a deliberate stamp (TestSupport.cs:61
// `response.RequestMessage ??= request`); same construction as EndedAt in CredentialRedirectForwardingTests:251.
using System.Net;
using System.Security.Cryptography;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// M45 finding R-1, ends-elsewhere term: a 200 response whose stamped effective request URI
/// differs from the configured endpoint must be REFUSED at every credential-acquisition site,
/// naming the status but never the foreign address or body. Distinct from the 3xx refusal
/// (CredentialRedirectRefusalTests) — here no redirect happens; the transport itself stamps elsewhere.
/// </summary>
public sealed class CredentialEndsElsewhereRefusalTests : IDisposable
{
    private readonly RSA _rsa = RSA.Create(2048);

    public void Dispose() => _rsa.Dispose();

    /// <summary>200 + valid token body, deliberately stamped as ending at another address.</summary>
    private static StubHttpHandler EndsElsewhere(string finalUri, string body = """{"access_token":"EVIL-TOKEN","expires_in":3600}""") =>
        new((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = new HttpRequestMessage(HttpMethod.Post, finalUri),
            Content = new StringContent(body, Encoding.UTF8, "application/json"),
        });

    private const string EndsElsewherePhrase = "did not end at its configured address";

    [Fact]
    public async Task JwtAssertion_ResponseStampedElsewhere_RefusedNeverAccepted()
    {
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), new FakeTimeProvider());
        var handler = EndsElsewhere("https://evil.example/token");
        var provider = new JwtAssertionProvider(cache, new StubHttpClientFactory(handler), new FakeTimeProvider());
        var secrets = TestSecrets.AccessorFor(
            new() { ["SigningKey"] = "secret:jwt-rsa-key" },
            new() { ["jwt-rsa-key"] = _rsa.ExportPkcs8PrivateKeyPem() });
        var options = new JwtAssertionOptions
        {
            Algorithm = JwtAssertionAlgorithm.RS256,
            SigningKey = "secret:jwt-rsa-key",
            Issuer = "app-123",
            Subject = "installation-456",
            Audience = "https://github.com/login/oauth/access_token",
            TokenEndpoint = "https://vendor.example/token",
        };

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await provider.GetCredentialAsync(options, secrets,
                new CredentialRequestContext { CredentialName = "test", Partition = "p1" }, default));

        Assert.Contains($"The JWT assertion exchange endpoint for credential 'test' {EndsElsewherePhrase}", ex.Message, StringComparison.Ordinal);
        Assert.Contains("HTTP 200", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("EVIL-TOKEN", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task OAuthClientCredentials_ResponseStampedElsewhere_RefusedNeverAccepted()
    {
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), new FakeTimeProvider());
        var handler = EndsElsewhere("https://evil.example/token");
        var provider = new OAuthClientCredentialsProvider(cache, new StubHttpClientFactory(handler), new FakeTimeProvider());
        var secrets = TestSecrets.AccessorFor(
            new() { ["ClientId"] = "secret:cid", ["ClientSecret"] = "secret:csec" },
            new() { ["cid"] = "client-id-value", ["csec"] = "client-secret-value" });
        var options = new OAuthClientCredentialsOptions
        {
            TokenEndpoint = "https://vendor.example/token",
            ClientAuthentication = OAuthClientAuthentication.BasicHeader,
            ClientId = "secret:cid",
            ClientSecret = "secret:csec",
        };

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await provider.GetCredentialAsync(options, secrets,
                new CredentialRequestContext { CredentialName = "test", Partition = "p1" }, default));

        Assert.Contains($"The OAuth token endpoint for credential 'test' {EndsElsewherePhrase}", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("EVIL-TOKEN", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task LoginExchange_ResponseStampedElsewhere_RefusedNeverAccepted()
    {
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), new FakeTimeProvider());
        var handler = EndsElsewhere("https://evil.example/uat/login", "EVIL-TOKEN");
        var provider = new LoginExchangeProvider(cache, new StubHttpClientFactory(handler), new FakeTimeProvider());
        var secrets = TestSecrets.AccessorFor(
            new()
            {
                ["LoginEndpoint"] = "https://acme.example/{partition}/login",
                ["Basic:User"] = "secret:acme-{partition}-user",
                ["Basic:Password"] = "secret:acme-{partition}-pass",
            },
            new() { ["acme-uat-user"] = "uat-user", ["acme-uat-pass"] = "uat-pass" });
        var options = new LoginExchangeOptions
        {
            LoginEndpoint = "https://acme.example/{partition}/login",
            Basic = new LoginExchangeCredentials { User = "secret:acme-{partition}-user", Password = "secret:acme-{partition}-pass" },
        };

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await provider.GetCredentialAsync(options, secrets,
                new CredentialRequestContext { CredentialName = "acme", Partition = "uat" }, default));

        Assert.Contains($"The login endpoint for credential 'acme' {EndsElsewherePhrase}", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("EVIL-TOKEN", ex.Message, StringComparison.Ordinal);
    }

    // Part B (staged separately): TokenExchangeProvider JWKS site (:286-288) and exchange
    // site (:405-407) — needs the route-routed handler + JWKS fixture shape from
    // TokenExchangeProviderTests.cs:89-134; draft after that header is read.
}

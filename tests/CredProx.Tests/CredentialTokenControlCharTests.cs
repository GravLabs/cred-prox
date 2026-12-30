using System.Net;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Edge 8: a token value carrying CR/LF or other control characters must be rejected
/// as a malformed token response. The rejection is held for the short negative TTL,
/// never for a token lifetime: calls inside it do not reach the endpoint again, and the
/// first call after it does.
/// </summary>
public sealed class CredentialTokenControlCharTests
{
    [Theory]
    [InlineData("""{"access_token":"abc\n"}""")]
    [InlineData("""{"access_token":"abc\rdef"}""")]
    [InlineData("""{"access_token":"   "}""")]
    [InlineData("""{"access_token":"abc"}""")]
    public async Task ControlCarryingToken_IsRejected_HeldForTheNegativeTtl_ThenRefetched(string body)
    {
        var calls = 0;
        var handler = new StubHttpHandler((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json"),
            };
        });
        var time = new FakeTimeProvider();
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), time);
        var provider = new OAuthClientCredentialsProvider(cache, new StubHttpClientFactory(handler), time);
        var secrets = TestSecrets.AccessorFor(
            new() { ["ClientSecret"] = "secret:cid-secret" },
            new() { ["cid-secret"] = "s3cret" });
        var options = new OAuthClientCredentialsOptions
        {
            TokenEndpoint = "https://vendor.example/token",
            ClientId = "cid",
            ClientSecret = "secret:cid-secret",
        };

        await Assert.ThrowsAsync<TokenValidationException>(async () =>
            await provider.GetCredentialAsync(options, secrets, new CredentialRequestContext { CredentialName = "cred" }, default));

        await Assert.ThrowsAsync<TokenValidationException>(async () =>
            await provider.GetCredentialAsync(options, secrets, new CredentialRequestContext { CredentialName = "cred" }, default));

        Assert.Equal(1, calls);

        time.Advance(new TokenCacheOptions().NegativeCacheTtl + TimeSpan.FromSeconds(1));
        await Assert.ThrowsAsync<TokenValidationException>(async () =>
            await provider.GetCredentialAsync(options, secrets, new CredentialRequestContext { CredentialName = "cred" }, default));

        Assert.Equal(2, calls);
    }
}
using System.Net;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Edge 9: a config reload that changes the bound options (scope, endpoint, client)
/// must not serve the old token. The cache key carries a fingerprint of the bound
/// options, so a changed option lands on a different key and refetches.
/// </summary>
public sealed class CredentialCacheFingerprintTests
{
    [Fact]
    public async Task ChangedScope_Refetches_OldTokenNeverServed()
    {
        var calls = 0;
        var handler = new StubHttpHandler((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("""{"access_token":"tok","expires_in":3600}""", Encoding.UTF8, "application/json"),
            };
        });
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), new FakeTimeProvider());
        var secrets = TestSecrets.AccessorFor(
            new() { ["ClientSecret"] = "secret:cid-secret" },
            new() { ["cid-secret"] = "s3cret" });

        var first = new OAuthClientCredentialsProvider(cache, new StubHttpClientFactory(handler), new FakeTimeProvider());
        var firstOptions = new OAuthClientCredentialsOptions
        {
            TokenEndpoint = "https://vendor.example/token",
            ClientId = "cid",
            ClientSecret = "secret:cid-secret",
            Scope = "a",
        };
        await first.GetCredentialAsync(firstOptions, secrets, new CredentialRequestContext { CredentialName = "cred" }, default);

        // Same options again: the cached token serves, no second fetch.
        await first.GetCredentialAsync(firstOptions, secrets, new CredentialRequestContext { CredentialName = "cred" }, default);
        Assert.Equal(1, calls);

        // A reload that changes the scope: a different key, a fresh fetch.
        var reloaded = new OAuthClientCredentialsProvider(cache, new StubHttpClientFactory(handler), new FakeTimeProvider());
        var reloadedOptions = new OAuthClientCredentialsOptions
        {
            TokenEndpoint = "https://vendor.example/token",
            ClientId = "cid",
            ClientSecret = "secret:cid-secret",
            Scope = "b",
        };
        await reloaded.GetCredentialAsync(reloadedOptions, secrets, new CredentialRequestContext { CredentialName = "cred" }, default);
        Assert.Equal(2, calls);
    }
}
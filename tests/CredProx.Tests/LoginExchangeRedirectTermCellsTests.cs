// M56 slice 1b unit 2 part D. Tests-only addition; each cell names the Stryker mutant it kills.
// WHY: leg-B survivors at LoginExchangeProvider.cs:99 (three status-boundary terms + the || operator),
// :103 (throw-statement removal) and :105 (refusal text). Every existing driver (CredentialRedirectRefusalTests
// LoginEndpointRedirect) fires the 3xx status term but asserts only the credential name, so no mutant on
// the other terms or the message tail is observed (covered-but-not-asserted). Throw literal verified
// same-turn at source :104-105: "The login endpoint for credential '{name}' answered with a redirect (HTTP {n});
// CredProx never follows redirects for credential acquisition." :118-121 gives non-success non-3xx a DISTINCT
// message ("failed with HTTP {n}."), which makes the 400 boundary cell decisive.
// Pipeline NOTE: raw StubHttpClientFactory — the CredProxRedirectGuard HANDLER is not installed here, so the
// provider's own :99/:108 inline static calls are the carriers under test (TestSupport.cs:61 keeps the
// deliberate stamp via ??=; unstamped responses auto-stamp to the ORIGINAL request).
using System.Net;
using System.Text;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Per-term cells for the LoginExchangeProvider redirect condition: each side of the || alone,
/// and both boundaries of the 3xx range (exactly-300 refused, exactly-400 is a failure, not a refusal).
/// </summary>
public sealed class LoginExchangeRedirectTermCellsTests
{
    private const string RedirectRefusalPhrase = "answered with a redirect";

    private static (LoginExchangeProvider Provider, StubHttpHandler Handler) Create(
        Func<HttpRequestMessage, int, HttpResponseMessage> responder)
    {
        var handler = new StubHttpHandler(responder);
        var cache = new InMemoryTokenCache(Options.Create(new TokenCacheOptions()), new FakeTimeProvider());
        var provider = new LoginExchangeProvider(cache, new StubHttpClientFactory(handler), new FakeTimeProvider());
        return (provider, handler);
    }

    private static async Task<InvalidOperationException> RunAsync(
        LoginExchangeProvider provider, string credentialName, string partition)
    {
        var secrets = TestSecrets.AccessorFor(
            new()
            {
                ["LoginEndpoint"] = $"https://acme.example/{{partition}}/login",
                ["Basic:User"] = "secret:acme-{partition}-user",
                ["Basic:Password"] = "secret:acme-{partition}-pass",
            },
            new() { ["acme-uat-user"] = "uat-user", ["acme-uat-pass"] = "uat-pass" });
        var options = new LoginExchangeOptions
        {
            LoginEndpoint = "https://acme.example/{partition}/login",
            Basic = new LoginExchangeCredentials { User = "secret:acme-{partition}-user", Password = "secret:acme-{partition}-pass" },
        };

        return await Assert.ThrowsAsync<InvalidOperationException>(async () =>
            await provider.GetCredentialAsync(options, secrets,
                new CredentialRequestContext { CredentialName = credentialName, Partition = partition }, default));
    }

    private static HttpResponseMessage WithBody(HttpStatusCode status, string body) =>
        new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };

    [Fact]
    public async Task StatusThreeHundred_RefusedAsRedirect()
    {
        // exactly-300: pins the >= 300 boundary (a > 300 mutant lands on :118 "failed with HTTP 300" instead)
        var (provider, _) = Create((_, _) => WithBody(HttpStatusCode.MultipleChoices, """{"access_token":"EVIL-TOK","expires_in":300}"""));

        var ex = await RunAsync(provider, "acme", "uat");

        Assert.Contains($"The login endpoint for credential 'acme' {RedirectRefusalPhrase}", ex.Message, StringComparison.Ordinal);
        Assert.Contains("(HTTP 300)", ex.Message, StringComparison.Ordinal);
        Assert.Contains("never follows redirects", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("EVIL-TOK", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task StatusFourHundred_IsFailureNotRedirectRefusal()
    {
        // exactly-400: the upper boundary is exclusive (a <= 400 mutant refuses this as a redirect)
        var (provider, _) = Create((_, _) => WithBody(HttpStatusCode.BadRequest, "{}"));

        var ex = await RunAsync(provider, "acme", "uat");

        Assert.Contains("failed with HTTP 400", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(RedirectRefusalPhrase, ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RewriteOnly200_RefusedByWasRedirectedTerm()
    {
        // fires the WasRedirected term ALONE: request rewritten in place, status 200, response stamped
        // with the ORIGINAL configured request (EndsElsewhere false). An && mutant parses and returns
        // the body instead of refusing.
        var configured = new Uri("https://acme.example/uat/login");
        var (provider, _) = Create((req, _) =>
        {
            req.RequestUri = new Uri("https://evil.example/uat/login");
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                RequestMessage = new HttpRequestMessage(HttpMethod.Post, configured),
                Content = new StringContent("""{"access_token":"EVIL-TOK","expires_in":300}""", Encoding.UTF8, "application/json"),
            };
        });

        var ex = await RunAsync(provider, "acme", "uat");

        Assert.Contains($"The login endpoint for credential 'acme' {RedirectRefusalPhrase}", ex.Message, StringComparison.Ordinal);
        Assert.Contains("(HTTP 200)", ex.Message, StringComparison.Ordinal);
        Assert.Contains("never follows redirects", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("EVIL-TOK", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task EndsElsewhere_FullRefusalMessageTailPinned()
    {
        // 1c smalls A — kills LoginExchangeProvider.cs:115 String -> '$""': the R-1 refusal is TWO
        // segments and the existing ends-elsewhere driver (CredentialEndsElsewhereRefusalTests)
        // asserts only the first; the :115 tail — status plus the never-accept sentence — is the
        // part a string mutant can empty unnoticed. Same stub shape as that harness: 200 stamped
        // at a foreign address, request itself untouched, so WasRedirected stays false.
        var (provider, _) = Create((_, _) => new HttpResponseMessage(HttpStatusCode.OK)
        {
            RequestMessage = new HttpRequestMessage(HttpMethod.Post, "https://evil.example/uat/login"),
            Content = new StringContent("""{"access_token":"EVIL-TOK","expires_in":300}""", Encoding.UTF8, "application/json"),
        });

        var ex = await RunAsync(provider, "acme", "uat");

        Assert.Contains("did not end at its configured address", ex.Message, StringComparison.Ordinal);
        Assert.Contains("(HTTP 200); CredProx never accepts a credential response from another address.", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("EVIL-TOK", ex.Message, StringComparison.Ordinal);
    }
}

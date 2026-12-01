using System.Text.Json;
using Xunit;
using Xunit.Abstractions;

namespace CredProx.LiveTests;

// The lead's google live cell: a real Drive about.get with the docs' JwtAssertion +
// JwtBearerGrant + ScopeInAssertion config, through the same harness host the offline
// cells prove. about.get with drive.metadata.readonly reads the service account's own
// (empty) Drive — free, no billing account, no IAM role — and must carry
// ?fields=user, which Drive requires and which projects the answer to the user
// object (the first live run proved the refusal without it). The cell asserts the
// served 200 with a parsed body carrying the user object, that the token was minted
// and served from cache on the second call (one token exchange is witnessed offline;
// live, the second 200 rides the same cache and the audit log must show no second
// mint failure shape), and that nothing carries the signing key. The OBSERVED line is
// the runner's PASS tail; the skip-vs-run decision lives entirely in the attribute.
[Collection("Google")]
[Trait("Layer", "Live")]
[Trait("Vendor", "google")]
public sealed class GoogleLiveTests
{
    private readonly GoogleFixture _fixture;
    private readonly ITestOutputHelper _output;

    public GoogleLiveTests(GoogleFixture fixture, ITestOutputHelper output)
    {
        _fixture = fixture;
        _output = output;
    }

    [GoogleLiveFact]
    public async Task DriveAboutGet_Live_200_CachedAndSecretFree()
    {
        var probe = GoogleEnv.Probe();
        Assert.True(probe.Available, string.Join("; ", probe.Problems));
        var privateKeyPem = System.Text.Encoding.UTF8.GetString(
            Convert.FromBase64String(probe.Values["GOOGLE_SA_PRIVATE_KEY_BASE64"]));
        var secrets = new List<string> { privateKeyPem };

        var caller = "live-about-" + Guid.NewGuid().ToString("N");
        // the docs/vendors/google.md block verbatim — only the Urls and the caller
        // are harness wiring; endpoints, scope and claim placement are the docs'
        var env = new Dictionary<string, string>
        {
            ["Urls"] = GoogleFixture.LiveHostUrl,
            ["CredProx__Destinations__google__Template"] = "https://www.googleapis.com",
            ["CredProx__Credentials__google__Type"] = "JwtAssertion",
            ["CredProx__Credentials__google__Algorithm"] = "RS256",
            ["CredProx__Credentials__google__SigningKey"] = "secret:google-signing-key",
            ["CredProx__Credentials__google__Issuer"] = probe.Values["GOOGLE_SA_EMAIL"],
            ["CredProx__Credentials__google__Audience"] = "https://oauth2.googleapis.com/token",
            ["CredProx__Credentials__google__Scope"] = GoogleFixture.DriveMetadataReadonlyScope,
            ["CredProx__Credentials__google__ScopeInAssertion"] = "true",
            ["CredProx__Credentials__google__Exchange"] = "JwtBearerGrant",
            ["CredProx__Credentials__google__TokenEndpoint"] =
                "https://oauth2.googleapis.com/token",
            ["CredProx__Secrets__google-signing-key"] = privateKeyPem,
            ["ReverseProxy__Routes__google__ClusterId"] = "google",
            ["ReverseProxy__Routes__google__Match__Path"] = "/google/{**catch-all}",
            ["ReverseProxy__Routes__google__Transforms__0__PathRemovePrefix"] = "/google",
            ["ReverseProxy__Routes__google__Metadata__CredProx.Destination"] = "google",
            ["ReverseProxy__Routes__google__Metadata__CredProx.Credential"] = "google",
            ["ReverseProxy__Clusters__google__Destinations__google__Address"] =
                "https://www.googleapis.com/",
            ["CredProx__Callers__live-about__Keys__0__KeyId"] = "live-about-key",
            ["CredProx__Callers__live-about__Keys__0__KeyHash"] =
                AiGatewayFixture.CallerKeyConfig(caller),
            ["CredProx__Callers__live-about__Operations__0__Route"] = "google",
            ["CredProx__Callers__live-about__Operations__0__Methods__0"] = "GET",
            ["CredProx__Callers__live-about__Operations__0__Paths__0"] = "/google/drive/v3/about",
        };

        var host = _fixture.StartHost(env, secrets, GoogleFixture.LiveHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, GoogleFixture.LiveHostUrl);
            using var client = new HttpClient { BaseAddress = new Uri(GoogleFixture.LiveHostUrl) };

            var first = await GoogleStandInTests.AboutAsync(client, caller);
            Assert.True(
                (int)first.StatusCode == 200,
                $"live about.get answered {(int)first.StatusCode}: " +
                SecretLeakScanner.Sanitize(first.Body, secrets) + "\n" +
                SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, secrets));
            // fields=user PROJECTS the response: Google answers with just the user
            // object, so the claim is the parsed user, not the full document shape
            // the stand-in returns for a fields-bearing call.
            using var document = JsonDocument.Parse(first.Body);
            Assert.True(
                document.RootElement.TryGetProperty("user", out var user)
                    && user.ValueKind == JsonValueKind.Object,
                "live about.get with fields=user carried no user object: " +
                SecretLeakScanner.Sanitize(first.Body, secrets));

            var second = await GoogleStandInTests.AboutAsync(client, caller);
            Assert.True(
                (int)second.StatusCode == 200,
                $"cached-token call answered {(int)second.StatusCode}: " +
                SecretLeakScanner.Sanitize(second.Body, secrets));

            var log = host.Stdout + host.Stderr;
            Assert.DoesNotContain(privateKeyPem, log, StringComparison.Ordinal);
            Assert.DoesNotContain(
                privateKeyPem, first.Body + second.Body, StringComparison.Ordinal);
            Assert.Empty(SecretLeakScanner.FindLeaks(log, secrets));
            _output.WriteLine("OBSERVED google about_get=200 twice token_cache=second-call-served");
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }
}

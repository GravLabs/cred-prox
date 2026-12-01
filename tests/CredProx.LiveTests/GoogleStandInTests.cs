using Xunit;

namespace CredProx.LiveTests;

// The standing offline proof for the google live cell, against the vendor stand-in.
// The host is configured with exactly the docs/vendors/google.md block — JwtAssertion,
// RS256, ScopeInAssertion true, Exchange JwtBearerGrant — with only the endpoints and
// the signing material repointed to the stand-in and the fixture's generated key. The
// claims here are the ones the live cell cannot count: the stand-in VERIFIES the
// minted assertion's RS256 signature (so the claim set and signing shape are real,
// not just present), the token is minted once and served from cache on the second
// call (/__minted stays at 1), and a refusal by an unknown caller key never reaches
// the vendor (/__calls does not move).
[Collection("Google")]
[Trait("Layer", "Offline")]
[Trait("Vendor", "google")]
public sealed class GoogleStandInTests
{
    private readonly GoogleFixture _fixture;

    public GoogleStandInTests(GoogleFixture fixture)
    {
        _fixture = fixture;
    }

    // The docs' config shape with the endpoints repointed; scope in the assertion is
    // what the stand-in's token endpoint demands, so a GREEN answer proves the
    // claim placement end to end offline.
    internal static Dictionary<string, string> HostEnv(
        GoogleFixture fixture, string callerKeyHash, string signingKeyPem, string? scope = null) =>
        new()
    {
        ["Urls"] = GoogleFixture.OfflineHostUrl,
        ["CredProx__Destinations__google__Template"] = GoogleFixture.StubUrl,
        ["CredProx__Credentials__google__Type"] = "JwtAssertion",
        ["CredProx__Credentials__google__Algorithm"] = "RS256",
        ["CredProx__Credentials__google__SigningKey"] = "secret:google-signing-key",
        ["CredProx__Credentials__google__Issuer"] = "harness@credprox-test.iam.gserviceaccount.com",
        ["CredProx__Credentials__google__Audience"] = "https://oauth2.googleapis.com/token",
        ["CredProx__Credentials__google__Scope"] =
            scope ?? GoogleFixture.DriveMetadataReadonlyScope,
        ["CredProx__Credentials__google__ScopeInAssertion"] = "true",
        ["CredProx__Credentials__google__Exchange"] = "JwtBearerGrant",
        ["CredProx__Credentials__google__TokenEndpoint"] = GoogleFixture.StubUrl + "/token",
        ["CredProx__Secrets__google-signing-key"] = signingKeyPem,
        ["ReverseProxy__Routes__google__ClusterId"] = "google",
        ["ReverseProxy__Routes__google__Match__Path"] = "/google/{**catch-all}",
        ["ReverseProxy__Routes__google__Transforms__0__PathRemovePrefix"] = "/google",
        ["ReverseProxy__Routes__google__Metadata__CredProx.Destination"] = "google",
        ["ReverseProxy__Routes__google__Metadata__CredProx.Credential"] = "google",
        ["ReverseProxy__Clusters__google__Destinations__google__Address"] =
            GoogleFixture.StubUrl + "/",
        ["CredProx__Callers__offline-about__Keys__0__KeyId"] = "offline-about-key",
        ["CredProx__Callers__offline-about__Keys__0__KeyHash"] = callerKeyHash,
        ["CredProx__Callers__offline-about__Operations__0__Route"] = "google",
        ["CredProx__Callers__offline-about__Operations__0__Methods__0"] = "GET",
        ["CredProx__Callers__offline-about__Operations__0__Paths__0"] = "/google/drive/v3/about",
    };

    [Fact]
    public async Task DriveAboutGet_SignatureVerified_MintedOnceCached_RefusalNeverReachesVendor()
    {
        await _fixture.StartStubAsync();
        var caller = "offline-about-" + Guid.NewGuid().ToString("N");
        var secrets = new List<string> { _fixture.PrivateKeyPem };
        var host = _fixture.StartHost(
            HostEnv(_fixture, AiGatewayFixture.CallerKeyConfig(caller), _fixture.PrivateKeyPem),
            secrets,
            GoogleFixture.OfflineHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, GoogleFixture.OfflineHostUrl);
            using var client = new HttpClient
            {
                BaseAddress = new Uri(GoogleFixture.OfflineHostUrl)
            };

            var first = await AboutAsync(client, caller);
            Assert.True(
                (int)first.StatusCode == 200,
                $"the stand-in answered {(int)first.StatusCode}: " +
                SecretLeakScanner.Sanitize(first.Body, secrets) + "\n" +
                SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, secrets));
            Assert.Contains("drive#about", first.Body, StringComparison.Ordinal);
            Assert.Equal(1, _fixture.StubMinted());

            var second = await AboutAsync(client, caller);
            Assert.True(
                (int)second.StatusCode == 200,
                $"cached-token call answered {(int)second.StatusCode}: " +
                SecretLeakScanner.Sanitize(second.Body, secrets));
            // the differential the live run cannot count: two about calls, one mint
            Assert.Equal(1, _fixture.StubMinted());

            // unknown caller key: CredProx's own problem document, vendor untouched
            var callsBefore = _fixture.StubCalls();
            var rejected = await AboutAsync(client, caller + "-wrong");
            Assert.True(
                (int)rejected.StatusCode == 401,
                $"unknown caller key answered {(int)rejected.StatusCode}");
            Assert.Contains(
                "application/problem+json", rejected.ContentType, StringComparison.Ordinal);
            Assert.Equal(callsBefore, _fixture.StubCalls());

            var log = host.Stdout + host.Stderr;
            Assert.Empty(SecretLeakScanner.FindLeaks(log, secrets));
            Assert.DoesNotContain(_fixture.PrivateKeyPem, first.Body, StringComparison.Ordinal);
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }

    // The gap the first live Google run exposed (lead, 2026-12-01, main aa3f876):
    // Drive refused this exact request with 400 reason=required location=fields
    // while the stand-in answered 200, so every offline leg was green over a
    // request Google refuses. This cell pins the stand-in to Google's refusal:
    // same authenticated call, no fields query, Google's named error shape back.
    [Fact]
    public async Task AboutGetWithoutFields_RefusedTheWayGoogleRefusesIt()
    {
        await _fixture.StartStubAsync();
        var caller = "offline-nofields-" + Guid.NewGuid().ToString("N");
        var secrets = new List<string> { _fixture.PrivateKeyPem };
        var host = _fixture.StartHost(
            HostEnv(_fixture, AiGatewayFixture.CallerKeyConfig(caller), _fixture.PrivateKeyPem),
            secrets,
            GoogleFixture.OfflineHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, GoogleFixture.OfflineHostUrl);
            using var client = new HttpClient
            {
                BaseAddress = new Uri(GoogleFixture.OfflineHostUrl)
            };

            var refused = await AboutAsync(client, caller, withFields: false);
            Assert.True(
                (int)refused.StatusCode == 400,
                $"about.get without fields answered {(int)refused.StatusCode}, " +
                "but Google answers 400: " +
                SecretLeakScanner.Sanitize(refused.Body, secrets));
            Assert.Contains("\"reason\":\"required\"", refused.Body, StringComparison.Ordinal);
            Assert.Contains("\"location\":\"fields\"", refused.Body, StringComparison.Ordinal);
            Assert.Empty(SecretLeakScanner.FindLeaks(host.Stdout + host.Stderr, secrets));
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }

    // Found in review of the Google fields-fidelity
    // change: nothing pinned the stand-in's vendor-side 401 on the about path, so the
    // auth-before-fields ordering the 400 refusal sits behind had no RED. This cell
    // hits the stand-in directly with no Authorization header AND no fields
    // parameter: Google checks credentials before method arguments and the stand-in
    // must answer the same way — reorder its two gates and this cell turns red with
    // the fields 400. The caller-key 401 inside the first cell is CredProx's own
    // refusal and never proves this vendor-side behaviour.
    [Fact]
    public async Task AboutGetWithoutBearer_AnswersTheVendorsInvalidCredentials_BeforeFields()
    {
        await _fixture.StartStubAsync();
        var secrets = new List<string> { _fixture.PrivateKeyPem };
        using var client = new HttpClient();
        var response = await client.GetAsync(GoogleFixture.StubUrl + "/drive/v3/about");
        var body = await response.Content.ReadAsStringAsync();
        Assert.True(
            (int)response.StatusCode == 401,
            $"no-bearer about.get answered {(int)response.StatusCode}, but Google " +
            "answers 401 Invalid Credentials before it ever looks at fields: " +
            SecretLeakScanner.Sanitize(body, secrets));
        Assert.Contains("\"message\":\"Invalid Credentials\"", body, StringComparison.Ordinal);
        Assert.Contains("\"status\":\"UNAUTHENTICATED\"", body, StringComparison.Ordinal);
        // the fields refusal must not be what answered: it would name fields
        Assert.DoesNotContain("\"location\":\"fields\"", body, StringComparison.Ordinal);
        Assert.Empty(SecretLeakScanner.FindLeaks(body, secrets));
    }

    internal record struct AboutResponse(int StatusCode, string Body, string ContentType);

    // withFields=false is the request Google refuses (400, reason required,
    // location fields) and the stand-in used to answer 200 — the first live run
    // proved that gap; the refusal cell pins the stand-in to Google's behaviour.
    internal static async Task<AboutResponse> AboutAsync(
        HttpClient client, string callerKey, bool withFields = true)
    {
        var path = "/google/drive/v3/about" + (withFields ? "?fields=user" : string.Empty);
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("X-CredProx-Key", callerKey);
        var response = await client.SendAsync(request);
        return new AboutResponse(
            (int)response.StatusCode,
            await response.Content.ReadAsStringAsync(),
            response.Content.Headers.ContentType?.ToString() ?? string.Empty);
    }
}

// The negative shapes the row demands: a wrong scope and a tampered signing key must
// each produce the documented fail-closed shape — a local problem document, the
// stand-in's named invalid_grant never turned into a served response — and neither
// the exchange failure nor the host log may surface the signing key.
[Collection("Google")]
[Trait("Layer", "Offline")]
[Trait("Vendor", "google")]
public sealed class GoogleNegativeTests
{
    private readonly GoogleFixture _fixture;

    public GoogleNegativeTests(GoogleFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    public async Task WrongScope_FailsClosed_WithoutLeakingTheSigningKey()
    {
        await _fixture.StartStubAsync();
        var caller = "offline-wrongscope-" + Guid.NewGuid().ToString("N");
        var secrets = new List<string> { _fixture.PrivateKeyPem };
        var env = GoogleStandInTests.HostEnv(
            _fixture, AiGatewayFixture.CallerKeyConfig(caller), _fixture.PrivateKeyPem,
            scope: "https://www.googleapis.com/auth/spreadsheets");
        var host = _fixture.StartHost(env, secrets, GoogleFixture.OfflineHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, GoogleFixture.OfflineHostUrl);
            using var client = new HttpClient
            {
                BaseAddress = new Uri(GoogleFixture.OfflineHostUrl)
            };
            var callsBefore = _fixture.StubCalls();
            var served = await GoogleStandInTests.AboutAsync(client, caller);
            Assert.True(
                (int)served.StatusCode != 200,
                "a scope the stand-in rejects must never produce a served 200");
            Assert.Contains(
                "application/problem+json", served.ContentType, StringComparison.Ordinal);
            // the refusal came FROM the stand-in, not from a client that never
            // reached it — and it was refused before any token was minted:
            Assert.True(
                _fixture.StubCalls() > callsBefore,
                "the refusal must have arrived at the stand-in, not been produced "
                + "by a client that never opened the socket");
            Assert.Equal(0, _fixture.StubMinted());
            var all = served.Body + host.Stdout + host.Stderr;
            Assert.DoesNotContain(_fixture.PrivateKeyPem, all, StringComparison.Ordinal);
            Assert.Empty(SecretLeakScanner.FindLeaks(all, secrets));
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }

    [Fact]
    public async Task TamperedSigningKey_FailsClosed_WithoutLeakingAnything()
    {
        await _fixture.StartStubAsync();
        var caller = "offline-tampered-" + Guid.NewGuid().ToString("N");
        // a signing key the stand-in has no public half for: every assertion it mints
        // is signed, but not by the account's key — the token endpoint must refuse
        using var foreign = System.Security.Cryptography.RSA.Create(2048);
        var foreignPem = foreign.ExportPkcs8PrivateKeyPem();
        var secrets = new List<string> { foreignPem };
        var env = GoogleStandInTests.HostEnv(
            _fixture, AiGatewayFixture.CallerKeyConfig(caller), foreignPem);
        var host = _fixture.StartHost(env, secrets, GoogleFixture.OfflineHostPort);
        try
        {
            await _fixture.WaitForHostAsync(host, GoogleFixture.OfflineHostUrl);
            using var client = new HttpClient
            {
                BaseAddress = new Uri(GoogleFixture.OfflineHostUrl)
            };
            var served = await GoogleStandInTests.AboutAsync(client, caller);
            Assert.True(
                (int)served.StatusCode != 200,
                "a foreign-key assertion must never produce a served 200");
            Assert.Contains(
                "application/problem+json", served.ContentType, StringComparison.Ordinal);
            Assert.Equal(0, _fixture.StubMinted());
            var all = served.Body + host.Stdout + host.Stderr;
            Assert.DoesNotContain(foreignPem, all, StringComparison.Ordinal);
            Assert.Empty(SecretLeakScanner.FindLeaks(all, secrets));
        }
        finally
        {
            HostStops.Force(host, secrets);
        }
    }
}

// Host teardown at cell end; the fixture's own Dispose is the backstop. Failure text
// is sanitized before it can echo a planted value.
internal static class HostStops
{
    public static void Force(LiveHosts.RunningHost host, IReadOnlyCollection<string> secrets)
    {
        try
        {
            host.Process.Kill(entireProcessTree: true);
            host.Process.WaitForExit(5000);
        }
        catch (InvalidOperationException)
        {
            // already exited
        }
    }
}

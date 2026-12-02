using Xunit;

namespace CredProx.SampleSmokes;

// Offline cells for the Data Factory sample: the managed-identity caller contract
// (a valid identity whose roles name no rule is admitted to nothing), both vendor
// credential shapes witnessed in the vendor's own request journal, the caller side
// carrying no vendor secret, and the certificateless connection refused at the
// mTLS front. Every token is minted per run by the fixture's issuer stand-in with
// the claims an Entra managed identity presents.
[Collection("DataFactory")]
public class DataFactorySmokeTests(DataFactoryFixture fixture)
{
    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task EveryRoute_WithoutAnyToken_IsRefusedWith401()
    {
        foreach (var path in new[] { "/records?page=1", "/orders?page=1" })
        {
            using var response = await fixture.Sample.GetAsync(path);
            Assert.Equal(401, (int)response.StatusCode);
        }
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task ValidClient_WithoutRoles_IsRefusedWith403()
    {
        // The client id is listed, so identity holds; no role names an operation rule,
        // so the allow-list admits nothing. An admit failure is 403, not 401.
        using var response = await GetAsync("/records?page=1", fixture.Issue());
        Assert.Equal(403, (int)response.StatusCode);
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task WrongAudience_IsRefusedWith401()
    {
        var token = fixture.Issue(
            audience: "api://credprox-some-other",
            roles: new[] { "read-records" });
        using var response = await GetAsync("/records?page=1", token);
        Assert.Equal(401, (int)response.StatusCode);
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task UnlistedClient_IsRefusedWith401()
    {
        // A correctly signed, correctly addressed token from an app nobody configured
        // is not a caller.
        var token = fixture.Issue(
            clientId: "demo-not-the-factory", roles: new[] { "read-records" });
        using var response = await GetAsync("/records?page=1", token);
        Assert.Equal(401, (int)response.StatusCode);
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task Records_SignInOnce_PagesThrough_VendorSeesItsSessionCredential()
    {
        var token = fixture.ValidToken();
        var ids = await fixture.WalkPagesAsync("/records", token);
        Assert.Equal(Enumerable.Range(1, 9).Select(n => $"r{n}"), ids);

        // The vendor's own journal: the sign-in happened at the vendor, and the paged
        // reads arrived carrying the session id the vendor itself handed out.
        var journal = await fixture.ReadJournalAsync(fixture.SessionAdmin);
        Assert.Contains(journal, entry => entry.Path == "/vendor/login");
        Assert.Contains(
            journal,
            entry => entry.Path.StartsWith("/records", StringComparison.Ordinal)
                && entry.Headers.GetValueOrDefault("Authorization", "")
                    .Contains(DataFactoryFixture.SessionCredential, StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task Records_CallerSeesNoVendorSecret()
    {
        using var page = await GetAsync("/records?page=1", fixture.ValidToken());
        page.EnsureSuccessStatusCode();
        var body = await page.Content.ReadAsStringAsync();
        Assert.DoesNotContain(DataFactoryFixture.SessionCredential, body, StringComparison.Ordinal);
        Assert.DoesNotContain("offline-session-password", body, StringComparison.Ordinal);

        var log = fixture.HostOutput();
        Assert.DoesNotContain(DataFactoryFixture.SessionCredential, log, StringComparison.Ordinal);
        Assert.DoesNotContain("offline-session-password", log, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task Orders_BothHopsPresentTheClientCertificate_AndBearerArrives()
    {
        var ids = await fixture.WalkPagesAsync("/orders", fixture.ValidToken());
        Assert.Equal(Enumerable.Range(1, 9).Select(n => $"o{n}"), ids);

        var journal = await fixture.ReadJournalAsync(fixture.MtlsApiAdmin);

        // Hop one, the token endpoint: client auth in Basic form AND the client
        // certificate the front verified, both seen by the vendor behind it.
        Assert.Contains(
            journal,
            entry => entry.Path.StartsWith("/oauth/token", StringComparison.Ordinal)
                && entry.Headers.GetValueOrDefault("Authorization", "")
                    .StartsWith("Basic ", StringComparison.Ordinal)
                && entry.Headers.ContainsKey("X-Vendor-Client-Cert"));

        // Hop two, the paged API calls: the same certificate subject, now with the
        // access token that hop one produced.
        Assert.Contains(
            journal,
            entry => entry.Path.StartsWith("/orders", StringComparison.Ordinal)
                && entry.Headers.GetValueOrDefault("X-Vendor-Client-Cert", "")
                    .Contains(DataFactoryFixture.ClientCertSubject, StringComparison.Ordinal)
                && entry.Headers.GetValueOrDefault("Authorization", "")
                    .Contains(DataFactoryFixture.MtlsAccessToken, StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task Orders_CallerSeesNoVendorSecret()
    {
        using var page = await GetAsync("/orders?page=1", fixture.ValidToken());
        page.EnsureSuccessStatusCode();
        var body = await page.Content.ReadAsStringAsync();
        Assert.DoesNotContain("offlineMtlsSecret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("offlineMtlsSecret", fixture.HostOutput(), StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Sample", "DataFactory")]
    public async Task MtlsFront_RefusesTheCertificatelessConnection()
    {
        var (code, transportFailure) = await fixture.CertificatelessFrontAttemptAsync();
        // Either nginx answers 400 for the missing certificate or the handshake itself
        // dies refusing the request - the vendor is never served either way.
        Assert.True(
            code is null or 400,
            $"certificateless request reached the vendor (status {code}, " +
            $"failure {transportFailure})");
    }

    private async Task<HttpResponseMessage> GetAsync(string path, string token)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        return await fixture.Sample.SendAsync(request);
    }
}

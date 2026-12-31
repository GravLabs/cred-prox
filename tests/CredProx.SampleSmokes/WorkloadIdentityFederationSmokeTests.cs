using Xunit;

namespace CredProx.SampleSmokes;

// Offline cells for the WorkloadIdentityFederation sample: the stand-in Entra
// verifies the platform token with an independent check (RS256 signature against
// the issuer's key, iss, aud, exp), exactly as the real verifier does, so the
// witnesses prove the whole federation flow — platform token fetched, presented as
// the client assertion, exchanged, attached — and the refused cells prove it fails
// closed when the platform token is expired or aimed at the wrong audience.
[Collection("WorkloadIdentityFederation")]
public class WorkloadIdentityFederationSmokeTests(WorkloadIdentityFederationFixture fixture)
{
    [WindowsTrustOptInFact]
    [Trait("Sample", "WorkloadIdentityFederation")]
    public async Task PlatformToken_PresentedAsClientAssertion()
    {
        var host = await fixture.StartHostAsync();
        await fixture.WaitForHostAsync(host);

        var oidcBefore = await fixture.OidcCallsAsync();
        var entraBefore = await fixture.EntraCallsAsync();
        using var client = new HttpClient { BaseAddress = new Uri(WorkloadIdentityFederationFixture.HostUrl) };
        var response = await client.GetAsync("/vendor/data");

        Assert.True(response.IsSuccessStatusCode,
            $"call failed: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}\n{host.Stderr}\n{fixture.CapturedDiagnostics()}");
        // The host fetched the platform token exactly once for this exchange…
        Assert.Equal(1, await fixture.OidcCallsAsync() - oidcBefore);
        Assert.Equal(1, await fixture.EntraCallsAsync() - entraBefore);
        // …and the stand-in Entra accepted it as a client assertion: its own
        // signature, issuer, lifetime, and the Azure federation audience all check.
        var witness = await fixture.WitnessAsync();
        Assert.Contains("\"signature\":true", witness);
        Assert.Contains("\"issuer\":true", witness);
        Assert.Contains("\"audience\":true", witness);
        Assert.Contains("\"lifetime\":true", witness);
        Assert.Contains("\"presentedAudience\":\"api://AzureADTokenExchange\"", witness);
    }

    [WindowsTrustOptInFact]
    [Trait("Sample", "WorkloadIdentityFederation")]
    public async Task ExchangedAccessToken_ReachesTheVendorRaw()
    {
        var host = await fixture.StartHostAsync();
        await fixture.WaitForHostAsync(host);

        using var client = new HttpClient { BaseAddress = new Uri(WorkloadIdentityFederationFixture.HostUrl) };
        var body = await client.GetStringAsync("/vendor/exact");

        // "ok" means the stand-in verified the platform token AND saw the exchanged
        // access token bearer-prefixed, byte-exact, on the vendor call.
        Assert.True(body == "ok", $"vendor did not see the exchanged token: {body}\n{fixture.CapturedDiagnostics()}");
    }

    [WindowsTrustOptInFact]
    [Trait("Sample", "WorkloadIdentityFederation")]
    public async Task Tokens_NeverReachTheCaller()
    {
        var host = await fixture.StartHostAsync();
        await fixture.WaitForHostAsync(host);

        using var client = new HttpClient { BaseAddress = new Uri(WorkloadIdentityFederationFixture.HostUrl) };
        var response = await client.GetAsync("/vendor/data");
        var body = await response.Content.ReadAsStringAsync();

        // The vendor echoes the Authorization it received; the caller sees the
        // scrubbed shape only, and neither token value crosses — the exchanged
        // access token is checked by value, the platform JWT by its absence of any
        // JWT-shaped material.
        Assert.True(response.IsSuccessStatusCode, $"echo failed: {(int)response.StatusCode} {body}\n{host.Stderr}\n{fixture.CapturedDiagnostics()}");
        Assert.Contains("Bearer [redacted]", body, StringComparison.Ordinal);
        Assert.DoesNotContain(WorkloadIdentityFederationFixture.AccessToken, body, StringComparison.Ordinal);
        Assert.DoesNotContain("eyJ", body, StringComparison.Ordinal); // base64url JWT header prefix
        var output = host.Stdout + host.Stderr;
        Assert.DoesNotContain(WorkloadIdentityFederationFixture.AccessToken, output, StringComparison.Ordinal);
    }

    [WindowsTrustOptInFact]
    [Trait("Sample", "WorkloadIdentityFederation")]
    public async Task ExpiredPlatformToken_FailsClosed_NoVendorCall()
    {
        // The OIDC stand-in stamps an already-expired platform token: Entra refuses
        // the exchange, the caller gets the documented credential problem, and the
        // vendor's own counter proves nothing was forwarded.
        var vendorBefore = await fixture.VendorCallsAsync();
        var host = await fixture.StartHostAsync("expired");
        await fixture.WaitForHostAsync(host);

        using var client = new HttpClient { BaseAddress = new Uri(WorkloadIdentityFederationFixture.HostUrl) };
        var response = await client.GetAsync("/vendor/data");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(502, (int)response.StatusCode);
        Assert.Contains("credprox.credential_unavailable", body, StringComparison.Ordinal);
        Assert.Equal(0, await fixture.VendorCallsAsync() - vendorBefore);
        // And the refusal was for the expiry: the stand-in recorded the assertion
        // it checked and its lifetime check failed. Without this the cell would
        // also pass on a host that never reached the exchange at all.
        var witness = await fixture.WitnessAsync();
        Assert.Contains("\"lifetime\":false", witness);
    }

    [WindowsTrustOptInFact]
    [Trait("Sample", "WorkloadIdentityFederation")]
    public async Task WrongAudiencePlatformToken_FailsClosed_NoVendorCall()
    {
        // A platform token minted for another audience: the federated credential's
        // audience check refuses it, with the same fail-closed shape.
        var vendorBefore = await fixture.VendorCallsAsync();
        var host = await fixture.StartHostAsync("wrong-audience");
        await fixture.WaitForHostAsync(host);

        using var client = new HttpClient { BaseAddress = new Uri(WorkloadIdentityFederationFixture.HostUrl) };
        var response = await client.GetAsync("/vendor/data");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(502, (int)response.StatusCode);
        Assert.Contains("credprox.credential_unavailable", body, StringComparison.Ordinal);
        Assert.Equal(0, await fixture.VendorCallsAsync() - vendorBefore);
        var witness = await fixture.WitnessAsync();
        Assert.Contains("\"audience\":false", witness);
    }

    [WindowsTrustOptInFact]
    [Trait("Sample", "WorkloadIdentityFederation")]
    public async Task ExchangedToken_CachedAcrossCalls()
    {
        var host = await fixture.StartHostAsync();
        await fixture.WaitForHostAsync(host);

        using var client = new HttpClient { BaseAddress = new Uri(WorkloadIdentityFederationFixture.HostUrl) };
        var before = await fixture.EntraCallsAsync();
        using var first = await client.GetAsync("/vendor/data");
        using var second = await client.GetAsync("/vendor/data");
        var after = await fixture.EntraCallsAsync();

        Assert.True(first.IsSuccessStatusCode && second.IsSuccessStatusCode,
            $"cached exchange failed: first {(int)first.StatusCode}, second {(int)second.StatusCode}\n{fixture.CapturedDiagnostics()}");
        // Across two vendor calls the stand-in tenant sees exactly one exchange:
        // the reuse that answers the second call is Azure.Identity's own credential
        // cache holding the access token — the layer that actually sits in front of
        // the token endpoint. A CredProx-level cache plant cannot move this counter.
        Assert.Equal(1, after - before);
    }

    [WindowsTrustOptInFact]
    [Trait("Sample", "WorkloadIdentityFederation")]
    public async Task AksProjectedTokenArm_ExchangesAndReachesVendor()
    {
        // The AKS arm of the documented switch: a projected token file replaces the
        // runner's OIDC callback, and WorkloadIdentityCredential carries that file's
        // content as the client assertion to the same stand-in tenant — the same
        // federation, arriving from the other platform, witnessed offline.
        var tokenFile = await fixture.MintProjectedTokenFileAsync();
        var host = await fixture.StartHostAsync(extraEnv: new Dictionary<string, string>
        {
            ["WIF__PLATFORM"] = "aks",
            ["AZURE_FEDERATED_TOKEN_FILE"] = tokenFile,
            ["AZURE_TENANT_ID"] = "local-tenant",
            ["AZURE_CLIENT_ID"] = "wif-demo-app",
        });
        await fixture.WaitForHostAsync(host);

        using var client = new HttpClient { BaseAddress = new Uri(WorkloadIdentityFederationFixture.HostUrl) };
        var response = await client.GetAsync("/vendor/data");
        Assert.True(response.IsSuccessStatusCode,
            $"aks arm failed: {(int)response.StatusCode} {await response.Content.ReadAsStringAsync()}\n{host.Stderr}\n{fixture.CapturedDiagnostics()}");
        var witness = await fixture.WitnessAsync();
        Assert.Contains("\"signature\":true", witness); // the stand-in verified the file's token as issuer-signed
        Assert.Contains("\"lifetime\":true", witness);
        Assert.Contains("\"audience\":true", witness);
    }

    [Fact]
    [Trait("Sample", "WorkloadIdentityFederation")]
    public async Task ShippedBytes_HaveNoValidationOverride_NoTrustFailsClosed()
    {
        // The promise the whole fixture leans on: the host trusts the stand-in ONLY
        // through SSL_CERT_FILE at process start and ships no validation override.
        // This cell goes red only when BOTH TLS hops are overridden (either one
        // failing already gives the 502); the per-hop "no override" half is a
        // source-grep review gate, not this cell.
        // Start it with that variable cleared and the handshake to the stand-in
        // fails — 502 fail-closed, vendor untouched. Plant any blanket-true
        // callback into the sample and this cell goes red while the other seven
        // stay green: that is the permanent witness for the shipped-bytes claim.
        var vendorBefore = await fixture.VendorCallsAsync();
        var host = await fixture.StartHostAsync(withTrustEnv: false);
        await fixture.WaitForHostAsync(host);

        using var client = new HttpClient { BaseAddress = new Uri(WorkloadIdentityFederationFixture.HostUrl) };
        var response = await client.GetAsync("/vendor/data");
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(502, (int)response.StatusCode);
        Assert.Contains("credprox.credential_unavailable", body, StringComparison.Ordinal);
        Assert.Equal(0, await fixture.VendorCallsAsync() - vendorBefore);
    }
}

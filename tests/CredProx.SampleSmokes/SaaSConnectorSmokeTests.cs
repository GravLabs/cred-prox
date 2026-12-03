using Xunit;

namespace CredProx.SampleSmokes;

// The SaaSConnector story as measured cells: ONE backend caller acting for MANY customers,
// the customer named per request by X-Customer. The vendor journal — every method, path and
// Authorization it received — is the isolation witness: what the proxy SENT, not what it
// claims. The onboarding/offboarding cells rewrite the running host's own appsettings.json;
// live reload re-binds without a restart. Each cell writes the config state it needs
// first; what persists across cells is the token cache and the vendor's token sequence,
// so no cell may assume cold-cache traffic — the onboarding cell tolerates the token
// mint its own wait causes on a cold cache.
[Collection("SaaSConnector")]
public sealed class SaaSConnectorSmokeTests
{
    private readonly SaaSConnectorFixture _fx;
    private readonly HttpClient _client = new() { BaseAddress = new Uri(SaaSConnectorFixture.ProxyUrl) };

    public SaaSConnectorSmokeTests(SaaSConnectorFixture fixture)
    {
        _fx = fixture;
    }

    [Fact]
    [Trait("Sample", "SaaSConnector")]
    public async Task TwoCustomers_EachReachesOwnInstance()
    {
        await EnsureBaseAsync();
        await _fx.ResetJournalAsync();

        var (acmeStatus, acmeBody) = await SaaSConnectorFixture.GetAsync(_client, "acme");
        var (globexStatus, globexBody) = await SaaSConnectorFixture.GetAsync(_client, "globex");

        Assert.Equal(200, acmeStatus);
        Assert.Contains("\"tenant\":\"acme\"", acmeBody);
        Assert.Equal(200, globexStatus);
        Assert.Contains("\"tenant\":\"globex\"", globexBody);

        var journal = await VendorCallsAsync();
        var acmeData = journal.Where(l => l.StartsWith("GET /acme/", StringComparison.Ordinal)).ToList();
        var globexData = journal.Where(l => l.StartsWith("GET /globex/", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(acmeData);
        Assert.NotEmpty(globexData);
        Assert.All(acmeData, l => Assert.Contains("Bearer tok-acme-", l, StringComparison.Ordinal));
        Assert.All(globexData, l => Assert.Contains("Bearer tok-globex-", l, StringComparison.Ordinal));
        // Neither tenant's base path was ever reached with the other's token.
        Assert.DoesNotContain(acmeData, l => l.Contains("tok-globex", StringComparison.Ordinal));
        Assert.DoesNotContain(globexData, l => l.Contains("tok-acme", StringComparison.Ordinal));

        // StripHeader is observable here: the vendor journals the tenant header it
        // received on every request, and on no request did one arrive.
        Assert.All(journal, l => Assert.EndsWith("X-Customer:", l, StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Sample", "SaaSConnector")]
    public async Task UnknownCustomer_400_NoVendorCall()
    {
        await EnsureBaseAsync();
        await _fx.WaitUntilAsync(
            "initech never returned to refused after the base config",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "initech")).Status == 400);
        await _fx.ResetJournalAsync();

        var (status, body) = await SaaSConnectorFixture.GetAsync(_client, "initech");
        Assert.Equal(400, status);
        Assert.Contains("credprox.partition_not_allowed", body);
        // The refused value is never echoed back.
        Assert.DoesNotContain("initech", body);

        // Fail-closed: nothing about initech ever reached the vendor.
        Assert.DoesNotContain(await VendorCallsAsync(),
            l => l.Contains("initech", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Sample", "SaaSConnector")]
    public async Task CraftedPath_CannotCross()
    {
        await EnsureBaseAsync();
        await _fx.ResetJournalAsync();

        // A crafted CUSTOMER value is refused at admission — the partition is matched
        // exactly against the allow-list, encoded spellings do not decode into it.
        foreach (var crafted in new[] { "../globex", "..%2Fglobex" })
        {
            var (status, body) = await SaaSConnectorFixture.GetAsync(_client, crafted);
            Assert.Equal(400, status);
            Assert.Contains("credprox.partition_not_allowed", body);
        }

        // A crafted PATH cannot move the request to another tenant's base either. Dot
        // segments are normalized before routing (client-side for the "../" spelling,
        // server-side for the encoded one), so the craft runs INSIDE the routed prefix:
        // the only way such a path is served at all is under the caller's own tenant
        // base — and the journal must SHOW it was served, not routed away unserved.
        await SaaSConnectorFixture.GetAsync(_client, "acme", "/api/data/../globex");
        await SaaSConnectorFixture.GetAsync(_client, "acme", "/api/data/%2e%2e/globex");
        // Deep enough to escape /acme if any stage ever RE-decoded a path after
        // routing normalized it — the classic re-normalization bug this guards.
        // Today this one normalizes to /globex, matches no route and is refused
        // unserved; the sweep below is witnessed by the paths that do route.
        await SaaSConnectorFixture.GetAsync(_client, "acme", "/api/data/%2e%2e/%2e%2e/%2e%2e/globex");
        // The double-encoded spelling stays an ordinary segment through the host's own
        // decode; only a stage that decodes the ALREADY-DECODED path turns it back into
        // dot segments deep enough to leave /acme. Correct code forwards it verbatim.
        await SaaSConnectorFixture.GetAsync(_client, "acme", "/api/data/%252e%252e/%252e%252e/%252e%252e/globex");
        var journal = await VendorCallsAsync();
        Assert.NotEmpty(journal); // the crafted requests were evaluated at the vendor
        Assert.All(journal, l =>
        {
            // Journal lines read "METHOD path | Authorization | X-Customer:<v>";
            // the path is what matters.
            var path = l[(l.IndexOf(' ') + 1)..];
            Assert.True(path.StartsWith("/acme", StringComparison.Ordinal),
                $"a crafted path reached another tenant's base: {l}");
        });
        Assert.DoesNotContain(journal, l => l.Contains(" /globex", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Sample", "SaaSConnector")]
    public async Task TokenCache_PerCustomerNoCollision()
    {
        await EnsureBaseAsync();
        await _fx.ResetJournalAsync();

        foreach (var _ in new[] { 0, 1 })
        {
            Assert.Equal(200, (await SaaSConnectorFixture.GetAsync(_client, "acme")).Status);
            Assert.Equal(200, (await SaaSConnectorFixture.GetAsync(_client, "globex")).Status);
        }

        var journal = await VendorCallsAsync();
        // Two calls per customer, at most one token exchange per customer — the cache
        // is keyed per (credential, partition) by a typed record (TokenCacheKey, a
        // (Credential, Partition) struct in InMemoryTokenCache): the partition is a
        // field, never a segment of a joined string, so values cannot re-segment each
        // other into one key.
        Assert.InRange(CountPrefix(journal, "POST /acme/oauth/token"), 0, 1);
        Assert.InRange(CountPrefix(journal, "POST /globex/oauth/token"), 0, 1);

        // And the data calls prove the cache never served one customer the other's token:
        // both rounds of each customer carry the SAME token, always its own.
        foreach (var tenant in new[] { "acme", "globex" })
        {
            var dataLines = journal
                .Where(l => l.StartsWith($"GET /{tenant}/api/data", StringComparison.Ordinal))
                .ToList();
            Assert.Equal(2, dataLines.Count);
            var tokens = dataLines.Select(l => l[(l.IndexOf("Bearer ", StringComparison.Ordinal) + 7)..])
                .Distinct()
                .ToList();
            Assert.Single(tokens);
            Assert.StartsWith($"tok-{tenant}-", tokens[0], StringComparison.Ordinal);
        }
    }

    [Fact]
    [Trait("Sample", "SaaSConnector")]
    public async Task Onboard_ByConfigReload()
    {
        await EnsureBaseAsync();
        await _fx.WaitUntilAsync(
            "initech never returned to refused before onboarding",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "initech")).Status == 400);
        await _fx.ResetJournalAsync();

        // Onboarding is a config edit: initech joins both allow-lists and gets its vendor
        // secret. Live reload re-binds Destinations and Credentials — no restart.
        _fx.ApplyConfig(_fx.BuildConfig(onboardInitech: true, killBackend: false));
        await _fx.WaitUntilAsync(
            "initech never worked after being added to the config",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "initech")).Status == 200);

        var (status, body) = await SaaSConnectorFixture.GetAsync(_client, "initech");
        Assert.Equal(200, status);
        Assert.Contains("\"tenant\":\"initech\"", body);
        // The journal witness for this cell is: the newly-onboarded customer reaches
        // its own instance carrying its OWN token prefix, and nothing else was touched.
        // A fresh token POST may appear here — the (credential, partition) token cache
        // outlives config churn, so on a cold cache this cell's own wait mints
        // initech's first token. That mint is this cell's doing and is tolerated;
        // traffic belonging to no tenant but initech is the failure the sweep guards.
        // Token mint counts per customer are guarded by TokenCache_PerCustomerNoCollision.
        var journal = await VendorCallsAsync();
        Assert.Contains(journal, l =>
            l.StartsWith("GET /initech/api/data", StringComparison.Ordinal)
            && l.Contains("Bearer tok-initech-", StringComparison.Ordinal));
        Assert.All(journal, l => Assert.True(
            l.StartsWith("GET /initech/", StringComparison.Ordinal)
            || l.StartsWith("POST /initech/oauth/token", StringComparison.Ordinal),
            $"the journal held traffic that was not initech's: {l}"));
    }

    [Fact]
    [Trait("Sample", "SaaSConnector")]
    public async Task Offboard_KillSwitch()
    {
        _fx.ApplyConfig(_fx.BuildConfig(onboardInitech: true, killBackend: false));
        await _fx.WaitUntilAsync(
            "initech never worked before the kill-switch test",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "initech")).Status == 200);

        // The per-caller kill switch flips by config reload and refuses EVERY customer
        // of that backend — no vendor call is made on the refusal path. Live reload is
        // polled, not instant, so the journal is cleared only AFTER the switch is
        // confirmed effective: the reload transition may still proxy calls in the old
        // config, and those are not this cell's claim.
        _fx.ApplyConfig(_fx.BuildConfig(onboardInitech: true, killBackend: true));
        await _fx.WaitUntilAsync(
            "the kill switch never refused acme",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "acme")).Status == 503);
        await _fx.ResetJournalAsync();

        var (acmeStatus, acmeBody) = await SaaSConnectorFixture.GetAsync(_client, "acme");
        Assert.Equal(503, acmeStatus);
        Assert.Contains("credprox.caller_disabled", acmeBody);
        var (initechStatus, initechBody) = await SaaSConnectorFixture.GetAsync(_client, "initech");
        Assert.Equal(503, initechStatus);
        Assert.Contains("credprox.caller_disabled", initechBody);
        Assert.Empty(await VendorCallsAsync());

        // Removing the switch serves again, same live reload, no restart.
        _fx.ApplyConfig(_fx.BuildConfig(onboardInitech: true, killBackend: false));
        await _fx.WaitUntilAsync(
            "acme never came back after the kill switch was removed",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "acme")).Status == 200);
    }

    [Fact]
    [Trait("Sample", "SaaSConnector")]
    public async Task Offboard_ByCustomerRemoval()
    {
        _fx.ApplyConfig(_fx.BuildConfig(onboardInitech: true, killBackend: false));
        await _fx.WaitUntilAsync(
            "initech never worked before removal",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "initech")).Status == 200);

        // Offboarding by removal: out of both allow-lists and its calls are refused
        // immediately, with the documented problem code; the other customers keep
        // working untouched.
        _fx.ApplyConfig(_fx.BaseConfig);
        await _fx.WaitUntilAsync(
            "initech was never refused after removal",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "initech")).Status == 400);

        var (status, body) = await SaaSConnectorFixture.GetAsync(_client, "initech");
        Assert.Equal(400, status);
        Assert.Contains("credprox.partition_not_allowed", body);
        Assert.DoesNotContain("initech", body);
        var (acmeStatus, acmeBody) = await SaaSConnectorFixture.GetAsync(_client, "acme");
        Assert.Equal(200, acmeStatus);
        Assert.Contains("\"tenant\":\"acme\"", acmeBody);
    }

    /// <summary>
    /// Rewrites the running host's config to the committed state (covers a cell that
    /// found the world left onboarded or killed by an earlier cell) and waits until
    /// acme serves again.
    /// </summary>
    private async Task EnsureBaseAsync()
    {
        _fx.ApplyConfig(_fx.BaseConfig);
        await _fx.WaitUntilAsync(
            "the base config never served acme",
            async () => (await SaaSConnectorFixture.GetAsync(_client, "acme")).Status == 200);
    }

    /// <summary>Journal lines that are real vendor calls (not the journal endpoints).</summary>
    private async Task<List<string>> VendorCallsAsync()
    {
        var journal = await _fx.JournalAsync();
        return journal
            .Where(l => !l.Contains(" /journal", StringComparison.Ordinal))
            .ToList();
    }

    private static int CountPrefix(List<string> lines, string prefix) =>
        lines.Count(l => l.StartsWith(prefix, StringComparison.Ordinal));
}

using System.Text.Json;
using Xunit;

namespace CredProx.SampleSmokes;

// The PowerBI sample, checked offline: the header key shape pages the vendor
// with exactly one sign-in that carries the configured vendor user, the
// Web.Contents ApiKeyName (query-string) shape is accepted because this
// caller opts into it with QueryParameterName and is stripped before the
// vendor sees it, a route outside the caller's operation allow-list is
// refused, and no vendor secret crosses back to the caller.
[Collection("PowerBI")]
public class PowerBISmokeTests
{
    private readonly PowerBIFixture _fixture;

    public PowerBISmokeTests(PowerBIFixture fixture)
    {
        _fixture = fixture;
    }

    [Fact]
    [Trait("Sample", "PowerBI")]
    public async Task HeaderKey_PagesThrough_AllPagesArrive()
    {
        // the vendor session is cached inside the sample host's process, so a
        // cell that counts sign-ins restarts the host first: exactly one
        // sign-in then holds in any execution order, not only when this cell
        // runs first
        await _fixture.RestartSampleAsync();
        await _fixture.ResetJournalAsync();

        var bodies = await _fixture.WalkAllPagesAsync(PowerBIFixture.GoodKey);

        Assert.Equal(3, bodies.Count);
        var ids = bodies
            .SelectMany(b => JsonDocument.Parse(b).RootElement.GetProperty("rows").EnumerateArray())
            .Select(row => row.GetProperty("id").GetInt32())
            .OrderBy(id => id)
            .ToList();
        Assert.Equal([1, 2, 3, 4, 5, 6], ids);

        var (logins, auths, headers, loginBodies) = await _fixture.VendorViewAsync();
        Assert.Equal(1, logins);
        Assert.Equal(3, auths.Count);
        Assert.All(auths, auth => Assert.Equal(PowerBIFixture.VendorSession, auth));
        // the caller key is stripped before forwarding: it never reaches the vendor
        Assert.All(headers, names => Assert.DoesNotContain("X-API-Key", names));
        // the one sign-in posted the configured vendor user as its own form
        // field with boundary (the wire field is lowercase user/ password,
        // fixed by the LoginExchange provider), as the vendor itself
        // recorded it
        Assert.Single(loginBodies);
        Assert.Contains("user=pipeline-reader&", loginBodies[0]);
    }

    [Fact]
    [Trait("Sample", "PowerBI")]
    public async Task QueryShapeKey_IsAccepted_StrippedOnForward()
    {
        // Web.Contents with ApiKeyName puts the key in the URL. This caller
        // opts into that shape (QueryParameterName = api-key), so the gateway
        // reads the key from the parameter, then strips it before forwarding.
        // The restart makes the sign-in count order-independent, as above.
        await _fixture.RestartSampleAsync();
        await _fixture.ResetJournalAsync();

        var (first, firstBody) = await _fixture.GetRecordsWithQueryKeyAsync(
            null, PowerBIFixture.GoodKey);
        var (second, _) = await _fixture.GetRecordsWithQueryKeyAsync(
            "p2", PowerBIFixture.GoodKey);

        Assert.Equal(200, first);
        Assert.Contains("rows", firstBody);
        Assert.Equal(200, second);

        var (logins, auths, recordsHeaders, _) = await _fixture.VendorViewAsync();
        Assert.Equal(1, logins);
        Assert.Equal(2, auths.Count);
        Assert.All(auths, auth => Assert.Equal(PowerBIFixture.VendorSession, auth));
        Assert.All(recordsHeaders, names => Assert.DoesNotContain("X-API-Key", names));
        // the parameter never arrives: no recorded vendor URL carries api-key
        // at all, and the second page's own cursor parameter did arrive
        var urls = await _fixture.JournalRecordUrlsAsync();
        Assert.Equal(2, urls.Count);
        Assert.All(urls, url => Assert.DoesNotContain("api-key", url,
            StringComparison.OrdinalIgnoreCase));
        Assert.Contains(urls, url => url.Contains("cursor=p2", StringComparison.Ordinal));
    }

    [Fact]
    [Trait("Sample", "PowerBI")]
    public async Task MissingOrWrongKey_IsRefused_NoVendorCall()
    {
        await _fixture.ResetJournalAsync();

        var missing = await _fixture.GetRecordsAsync(null, null);
        var wrong = await _fixture.GetRecordsAsync(null, PowerBIFixture.WrongKey);

        Assert.Equal(401, missing.Status);
        Assert.Contains("credprox.caller_unauthenticated", missing.Body);
        Assert.Equal(401, wrong.Status);
        Assert.Contains("credprox.caller_unauthenticated", wrong.Body);
        var (logins, _, recordsHeaders, _) = await _fixture.VendorViewAsync();
        Assert.Equal(0, logins);
        Assert.Empty(recordsHeaders);
    }

    [Fact]
    [Trait("Sample", "PowerBI")]
    public async Task RouteOutsideAllowList_IsRefused_NoVendorCall()
    {
        // the report key's allow-list names the records route only; the
        // stand-in also serves /archive, but the gateway refuses it first
        await _fixture.ResetJournalAsync();

        using var request = new HttpRequestMessage(HttpMethod.Get, "/archive");
        request.Headers.TryAddWithoutValidation("X-API-Key", PowerBIFixture.GoodKey);
        var response = await _fixture.Sample.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(403, (int)response.StatusCode);
        Assert.Contains("credprox.operation_not_allowed", body);
        Assert.Equal(0, await _fixture.JournalCountAsync());
    }

    [Fact]
    [Trait("Sample", "PowerBI")]
    public async Task CallerSeesNoVendorSecret()
    {
        var bodies = await _fixture.WalkAllPagesAsync(PowerBIFixture.GoodKey);
        var all = string.Concat(bodies);

        // the vendor session and its password are the gateway's business only
        Assert.DoesNotContain(PowerBIFixture.VendorSession, all,
            StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("demo-vendor-password", all, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("pipeline-reader", all, StringComparison.OrdinalIgnoreCase);
    }
}

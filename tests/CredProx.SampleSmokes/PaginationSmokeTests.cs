using System.Net;
using System.Text.Json;
using Xunit;

namespace CredProx.SampleSmokes;

// Offline cells for the Pagination sample: the example IPipelineFeature walks the
// stand-in's rel="next" links and merges three pages into one response. The stand-in's
// journal is the witness of what each page request carried upstream.
[Collection("Pagination")]
public class PaginationSmokeTests(PaginationFixture fixture)
{
    [Fact]
    [Trait("Sample", "Pagination")]
    public async Task AllPages_AreMerged_AndEveryPageCarriesTheCredential()
    {
        var host = await fixture.StartHostAsync();

        using var client = new HttpClient { BaseAddress = new Uri(PaginationFixture.HostUrl) };
        using var response = await client.GetAsync("/vendor/items");
        var body = await response.Content.ReadAsStringAsync();

        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {body}\n{host.Stderr}");
        Assert.False(response.Headers.Contains("Link")); // the merged response has no next page
        Assert.Equal(Enumerable.Range(1, 9), ItemIds(body));

        var journal = await fixture.JournalAsync();
        Assert.Equal(["", "?page=2", "?page=3"], journal.Select(e => e.Query));
        Assert.All(journal, entry =>
        {
            Assert.True(entry.Authorized);
            Assert.StartsWith("Bearer pg-token-", entry.Authorization, StringComparison.Ordinal);
            Assert.Equal("2024-10-01", entry.ApiVersion); // the request feature's header, cloned too
        });
        Assert.Single(journal.Select(e => e.Authorization).Distinct()); // one cached token, every page

        // Page 2 reflects the credential; the scrubber ran on that page before the merge.
        Assert.DoesNotContain("pg-token-", body, StringComparison.Ordinal);
        Assert.Contains("[redacted]", body, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Sample", "Pagination")]
    public async Task RefreshOn401_MidWalk_RetriesThePage_AndLaterPagesCarryTheFreshToken()
    {
        var host = await fixture.StartHostAsync();
        await fixture.ExpireTokenAfterPageAsync(1);
        var tokensBefore = await fixture.TokensIssuedAsync();

        using var client = new HttpClient { BaseAddress = new Uri(PaginationFixture.HostUrl) };
        using var response = await client.GetAsync("/vendor/items");
        var body = await response.Content.ReadAsStringAsync();

        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {body}\n{host.Stderr}");
        Assert.Equal(Enumerable.Range(1, 9), ItemIds(body));

        var journal = await fixture.JournalAsync();
        Assert.Equal(["", "?page=2", "?page=2", "?page=3"], journal.Select(e => e.Query));
        Assert.Equal([true, false, true, true], journal.Select(e => e.Authorized));
        var first = journal[0].Authorization;
        var fresh = journal[2].Authorization;
        Assert.Equal(first, journal[1].Authorization); // page 2 first went out with the expired token
        Assert.NotEqual(first, fresh);                 // refresh-on-401 attached a new one
        Assert.Equal(fresh, journal[3].Authorization); // and page 3 was cloned from the retry
        Assert.Equal(2, await fixture.TokensIssuedAsync() - tokensBefore); // start-up fetch + one refresh
    }

    [Fact]
    [Trait("Sample", "Pagination")]
    public async Task MaxPagesExceeded_Returns502Problem_NotAPartialResult()
    {
        var host = await fixture.StartHostAsync(new() { ["Pagination__MaxPages"] = "2" });

        using var client = new HttpClient { BaseAddress = new Uri(PaginationFixture.HostUrl) };
        using var response = await client.GetAsync("/vendor/items");
        var body = await response.Content.ReadAsStringAsync();

        Assert.True(response.StatusCode == HttpStatusCode.BadGateway, $"{(int)response.StatusCode} {body}\n{host.Stderr}");
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        Assert.True(ProblemCode(body) == "pagination.max_pages_exceeded", body);
        Assert.Equal(2, (await fixture.JournalAsync()).Length); // page 3 was never requested
    }

    [Fact]
    [Trait("Sample", "Pagination")]
    public async Task MaxBytesExceeded_Returns502Problem()
    {
        var host = await fixture.StartHostAsync(new() { ["Pagination__MaxBytes"] = "200" });

        using var client = new HttpClient { BaseAddress = new Uri(PaginationFixture.HostUrl) };
        using var response = await client.GetAsync("/vendor/items");
        var body = await response.Content.ReadAsStringAsync();

        Assert.True(response.StatusCode == HttpStatusCode.BadGateway, $"{(int)response.StatusCode} {body}\n{host.Stderr}");
        Assert.True(ProblemCode(body) == "pagination.max_bytes_exceeded", body);
    }

    [Fact]
    [Trait("Sample", "Pagination")]
    public async Task OffOriginNextLink_IsRefused_AndNeverFollowed()
    {
        var host = await fixture.StartHostAsync();

        using var client = new HttpClient { BaseAddress = new Uri(PaginationFixture.HostUrl) };
        using var response = await client.GetAsync("/vendor/offorigin");
        var body = await response.Content.ReadAsStringAsync();

        Assert.True(response.StatusCode == HttpStatusCode.BadGateway, $"{(int)response.StatusCode} {body}\n{host.Stderr}");
        Assert.True(ProblemCode(body) == "pagination.next_link_refused", body);
        var journal = await fixture.JournalAsync();
        var only = Assert.Single(journal); // the 127.0.0.1 link reaches the same stand-in if followed
        Assert.Equal("/offorigin", only.Path);
    }

    [Fact]
    [Trait("Sample", "Pagination")]
    public async Task FailingPage_IsReturnedInsteadOfAMerge()
    {
        var host = await fixture.StartHostAsync();

        using var client = new HttpClient { BaseAddress = new Uri(PaginationFixture.HostUrl) };
        using var response = await client.GetAsync("/vendor/broken");
        var body = await response.Content.ReadAsStringAsync();

        Assert.True(response.StatusCode == HttpStatusCode.ServiceUnavailable, $"{(int)response.StatusCode} {body}\n{host.Stderr}");
        Assert.DoesNotContain("\"items\"", body, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Sample", "Pagination")]
    public async Task RouteWithoutOptIn_ReturnsPageOneUntouched()
    {
        var host = await fixture.StartHostAsync();

        using var client = new HttpClient { BaseAddress = new Uri(PaginationFixture.HostUrl) };
        using var response = await client.GetAsync("/raw/items");
        var body = await response.Content.ReadAsStringAsync();

        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {body}\n{host.Stderr}");
        Assert.Equal([1, 2, 3], ItemIds(body));
        Assert.Contains("rel=\"next\"", string.Join(",", response.Headers.GetValues("Link")), StringComparison.Ordinal);
        Assert.Single(await fixture.JournalAsync());
    }

    [Fact]
    [Trait("Sample", "Pagination")]
    public async Task ResponseFeature_RenamesTheField()
    {
        var host = await fixture.StartHostAsync();

        using var client = new HttpClient { BaseAddress = new Uri(PaginationFixture.HostUrl) };
        using var response = await client.GetAsync("/shaped/me");
        var body = await response.Content.ReadAsStringAsync();

        Assert.True(response.StatusCode == HttpStatusCode.OK, $"{(int)response.StatusCode} {body}\n{host.Stderr}");
        using var document = JsonDocument.Parse(body);
        Assert.Equal("Ada Lovelace", document.RootElement.GetProperty("name").GetString());
        Assert.False(document.RootElement.TryGetProperty("full_name", out _));
    }

    private static int[] ItemIds(string body)
    {
        using var document = JsonDocument.Parse(body);
        return document.RootElement.GetProperty("items").EnumerateArray()
            .Select(item => item.GetProperty("id").GetInt32())
            .ToArray();
    }

    private static string? ProblemCode(string body)
    {
        using var document = JsonDocument.Parse(body);
        // CredProx problem documents carry the code at the top level (RFC 9457).
        return document.RootElement.TryGetProperty("code", out var code)
            ? code.GetString()
            : null;
    }
}

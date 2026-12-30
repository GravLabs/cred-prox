using CredProx;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The refresh-on-401 invalidation: it drops only the token the rejected request carried,
/// and at most once per cool-down for a key, so caller-provoked 401s cannot turn into one
/// token-endpoint fetch each.
/// </summary>
public sealed class InMemoryTokenCacheTryInvalidateTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly TimeSpan Interval = TimeSpan.FromSeconds(30);

    private readonly FakeTimeProvider _time = new(T0);
    private int _fetches;

    [Fact]
    public async Task TryInvalidate_ValueStillCached_DropsItAndTheNextAcquireRefetches()
    {
        var cache = CreateCache();
        var first = await GetAsync(cache);

        Assert.True(cache.TryInvalidate("cred", null, first, Interval));

        Assert.Equal("token-2", await GetAsync(cache));
        Assert.Equal(2, _fetches);
    }

    [Fact]
    public async Task TryInvalidate_ValueAlreadyReplaced_KeepsTheNewerTokenWithoutAFetch()
    {
        var cache = CreateCache();
        var stale = await GetAsync(cache);
        Assert.True(cache.TryInvalidate("cred", null, stale, Interval));
        var fresh = await GetAsync(cache);

        // A second request that carried the same stale token draws its own 401.
        Assert.True(cache.TryInvalidate("cred", null, stale, Interval));

        Assert.Equal(fresh, await GetAsync(cache));
        Assert.Equal(2, _fetches);
    }

    [Fact]
    public async Task TryInvalidate_SameKeyInsideTheInterval_IsRefusedAndKeepsTheToken()
    {
        var cache = CreateCache();
        Assert.True(cache.TryInvalidate("cred", null, await GetAsync(cache), Interval));
        var fresh = await GetAsync(cache);

        _time.Advance(Interval - TimeSpan.FromSeconds(1));

        Assert.False(cache.TryInvalidate("cred", null, fresh, Interval));
        Assert.Equal(fresh, await GetAsync(cache));
        Assert.Equal(2, _fetches);
    }

    [Fact]
    public async Task TryInvalidate_SameKeyAfterTheInterval_DropsAgain()
    {
        var cache = CreateCache();
        Assert.True(cache.TryInvalidate("cred", null, await GetAsync(cache), Interval));
        var fresh = await GetAsync(cache);

        _time.Advance(Interval);

        Assert.True(cache.TryInvalidate("cred", null, fresh, Interval));
        Assert.Equal("token-3", await GetAsync(cache));
    }

    [Fact]
    public async Task TryInvalidate_OtherPartition_IsNotThrottledByThisOne()
    {
        var cache = CreateCache();
        Assert.True(cache.TryInvalidate("cred", null, await GetAsync(cache), Interval));
        var other = await GetAsync(cache, "tenant-b");

        Assert.True(cache.TryInvalidate("cred", "tenant-b", other, Interval));
    }

    private ValueTask<string> GetAsync(InMemoryTokenCache cache, string? partition = null) =>
        cache.GetTokenAsync(
            "cred",
            partition,
            _ =>
            {
                var n = Interlocked.Increment(ref _fetches);
                return new ValueTask<(string, DateTimeOffset)>(($"token-{n}", T0 + TimeSpan.FromHours(1)));
            },
            CancellationToken.None);

    private InMemoryTokenCache CreateCache() => new(Options.Create(new TokenCacheOptions()), _time);
}

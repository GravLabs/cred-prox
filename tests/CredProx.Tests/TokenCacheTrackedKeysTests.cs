using CredProx;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Audit NV8: the <c>(credential, partition)</c> table must not grow without bound —
/// the partition dimension is caller-influenced. Once the table passes
/// <see cref="TokenCacheOptions.MaxTrackedKeys"/>, entries holding nothing servable are
/// swept; live tokens, negative entries inside their TTL and in-flight fetches are never
/// dropped, and <c>0</c> disables sweeping.
/// </summary>
public sealed class TokenCacheTrackedKeysTests
{
    private static readonly DateTimeOffset T0 = new(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

    private static InMemoryTokenCache CreateCache(int maxTrackedKeys, TimeProvider? time = null) =>
        new(Options.Create(new TokenCacheOptions { MaxTrackedKeys = maxTrackedKeys }), time ?? new FakeTimeProvider(T0));

    private static ValueTask<(string, DateTimeOffset)> Token(string value, int lifetimeSeconds, DateTimeOffset startedAt) =>
        ValueTask.FromResult((value, startedAt + TimeSpan.FromSeconds(lifetimeSeconds)));

    [Fact]
    public async Task BoundedTable_SweepsExpiredEntries_OnTheNextStore()
    {
        // The bound cell: 24 keys expire, one live fetch follows — the sweep must bring
        // the table back to the cap and keep the live key.
        var time = new FakeTimeProvider(T0);
        var cache = CreateCache(8, time);

        // Lifetime 100 s → refresh at +70 s (80 % and the skew bound coincide there).
        for (var i = 0; i < 24; i++)
        {
            Assert.Equal("token-" + i, await cache.GetTokenAsync("cred", "p" + i,
                _ => Token("token-" + i, 100, time.GetUtcNow()), default));
        }

        time.SetUtcNow(T0 + TimeSpan.FromSeconds(90));
        Assert.Equal("token-24", await cache.GetTokenAsync("cred", "p24",
            _ => Token("token-24", 100, time.GetUtcNow()), default));

        // Expired entries hold nothing servable: the sweep drops them, the live key stays.
        Assert.True(cache.TrackedKeyCount <= 8,
            $"tracked {cache.TrackedKeyCount} keys for cap 8 after every old entry expired");
        Assert.Equal("token-24", await cache.GetTokenAsync("cred", "p24",
            _ => Token("changed", 100, time.GetUtcNow()), default));
    }

    [Fact]
    public async Task Sweep_KeepsLiveEntries_ServingWithoutRefetch()
    {
        // The other side of the bound: over-cap alone evicts nothing that still serves.
        var time = new FakeTimeProvider(T0);
        var cache = CreateCache(4, time);
        var calls = 0;

        for (var i = 0; i < 10; i++)
        {
            await cache.GetTokenAsync("cred", "p" + i, _ =>
            {
                calls++;
                return Token("token", 3600, time.GetUtcNow());
            }, default);
        }

        // Store #11 trips the sweep with everything live: count exceeds the cap on
        // purpose — live keys are never the swept ones.
        await cache.GetTokenAsync("cred", "extra", _ =>
        {
            calls++;
            return Token("token", 3600, time.GetUtcNow());
        }, default);
        Assert.Equal(11, calls);

        for (var i = 0; i < 10; i++)
        {
            Assert.Equal("token", await cache.GetTokenAsync("cred", "p" + i, _ =>
            {
                calls++;
                return Token("token", 3600, time.GetUtcNow());
            }, default));
        }

        Assert.Equal(11, calls); // no refetch: the sweep left the live entries serving
    }

    [Fact]
    public async Task Sweep_KeepsNegativeCacheEntries_InsideTheirTtl()
    {
        // A remembered failure is servable content (it rethrows without a vendor call):
        // the sweep keeps it until its own TTL passes.
        var time = new FakeTimeProvider(T0);
        var cache = CreateCache(4, time);
        var badCalls = 0;

        for (var i = 0; i < 5; i++)
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => cache.GetTokenAsync("cred", "bad" + i, _ =>
            {
                badCalls++;
                throw new InvalidOperationException("down");
            }, default).AsTask());
        }

        Assert.Equal(5, badCalls);
        await cache.GetTokenAsync("cred", "good", _ => Token("ok", 3600, time.GetUtcNow()), default);

        await Assert.ThrowsAsync<InvalidOperationException>(() => cache.GetTokenAsync("cred", "bad0", _ =>
        {
            badCalls++;
            throw new InvalidOperationException("down");
        }, default).AsTask());
        Assert.Equal(5, badCalls); // rethrown from the negative cache: kept through the sweep
    }

    [Fact]
    public async Task MaxTrackedKeysZero_DisablesSweeping()
    {
        // The documented escape hatch: 0 tracks forever, whatever else happens.
        var time = new FakeTimeProvider(T0);
        var cache = CreateCache(0, time);

        for (var i = 0; i < 6; i++)
        {
            await cache.GetTokenAsync("cred", "p" + i, _ => Token("token", 100, time.GetUtcNow()), default);
        }

        time.SetUtcNow(T0 + TimeSpan.FromSeconds(90));
        await cache.GetTokenAsync("cred", "p6", _ => Token("token", 100, time.GetUtcNow()), default);

        Assert.Equal(7, cache.TrackedKeyCount);
    }

    [Fact]
    public void MaxTrackedKeys_RejectsNegativeValues()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new TokenCacheOptions { MaxTrackedKeys = -1 });
    }
}

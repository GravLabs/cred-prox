using Xunit;

namespace CredProx.SampleSmokes;

// The Google sample's smoke, cell by cell — offline against the stand-in that
// verifies the RS256 assertion it receives. Filter with --filter Sample=Google.
[Collection("Google")]
public sealed class GoogleSmokeTests
{
    private readonly GoogleFixture _world;

    public GoogleSmokeTests(GoogleFixture world) => _world = world;

    [Fact]
    [Trait("Sample", "Google")]
    public async Task About_CallerKeyRequired_ProxiedWithMintedToken()
    {
        // The caller allow-list refuses before the token exchange is touched; with
        // the key the stand-in's 200 means the assertion verified, the exchange
        // answered, and the access token rode the proxied call.
        // the refused call must not touch the exchange: the mint counter across it is flat
        var mintedBefore = await _world.StubIntAsync("/__minted");
        var refused = await _world.GetAboutAsync(callerKey: null);
        var mintedRefused = await _world.StubIntAsync("/__minted");
        var ok = await _world.GetAboutAsync(GoogleFixture.CallerKeyRaw);

        Assert.Equal(401, refused.Status);
        Assert.Equal(mintedBefore, mintedRefused);
        Assert.Equal(200, ok.Status);
    }

    [Fact]
    [Trait("Sample", "Google")]
    public async Task AccessTokenMintsOnce_CachedAcrossCalls()
    {
        var first = await _world.GetAboutAsync(GoogleFixture.CallerKeyRaw);
        var second = await _world.GetAboutAsync(GoogleFixture.CallerKeyRaw);

        Assert.Equal(200, first.Status);
        Assert.Equal(200, second.Status);
        Assert.Equal(1, await _world.StubIntAsync("/__minted"));
    }
}

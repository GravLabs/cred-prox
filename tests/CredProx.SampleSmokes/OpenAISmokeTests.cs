using System.Text.Json;
using Xunit;

namespace CredProx.SampleSmokes;

// The OpenAI sample's smoke, cell by cell — offline against the stand-in that
// answers only to the planted provider key. Filter with --filter Sample=OpenAI.
[Collection("OpenAI")]
public sealed class OpenAISmokeTests
{
    private readonly OpenAIFixture _world;

    public OpenAISmokeTests(OpenAIFixture world) => _world = world;

    [Fact]
    [Trait("Sample", "OpenAI")]
    public async Task Chat_CallerKeyRequired_ProviderKeyCarried_UsageReturned()
    {
        var refused = await _world.ChatAsync(callerKey: null);
        var ok = await _world.ChatAsync(OpenAIFixture.CallerKeyRaw);

        // The 200 means the stand-in accepted Bearer <planted key> even though the
        // caller sent its own bearer — the caller token was stripped and replaced,
        // never forwarded next to the provider key.
        Assert.Equal(401, refused.Status);
        Assert.Equal(200, ok.Status);
        // parsed, not substring-matched: the stand-in pretty-prints like the
        // real API now, and an assertion on the compact bytes failed on a
        // correct answer — this is the offline-visible face of that fault
        JsonDocument? parsed = null;
        try
        {
            parsed = JsonDocument.Parse(ok.Body);
        }
        catch (JsonException)
        {
            // surfaces as the named failure below
        }
        using (parsed)
        {
            Assert.True(
                parsed is not null,
                $"chat body is not JSON: {ok.Body}");
            Assert.True(
                parsed!.RootElement.TryGetProperty("usage", out var usage)
                && usage.TryGetProperty("total_tokens", out var total)
                && total.ValueKind == JsonValueKind.Number
                && total.GetInt32() == 12,
                $"chat body carries no usage.total_tokens=12: {ok.Body}");
        }

        Assert.DoesNotContain(OpenAIFixture.StubApiKey, ok.Body, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Sample", "OpenAI")]
    public async Task Models_CallerGate_NothingCarriesTheKey()
    {
        var refused = await _world.ModelsAsync(callerKey: null);
        var ok = await _world.ModelsAsync(OpenAIFixture.CallerKeyRaw);

        Assert.Equal(401, refused.Status);
        Assert.Equal(200, ok.Status);
        Assert.Contains("stub-mini", ok.Body, StringComparison.Ordinal);
        Assert.DoesNotContain(OpenAIFixture.StubApiKey, ok.Body, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Sample", "OpenAI")]
    public async Task Models_EchoKeyUpstream_ProviderKeyScrubbed_CallerTokenUnseen()
    {
        // A hostile stand-in hand-armed to echo the bearer it received. CredProx's
        // own response scrub must keep the provider key out of what the caller
        // sees (the scrubbed reflection is what a leaked upstream could hand back),
        // and the caller's own bearer is stripped before egress — it never reaches
        // upstream at all, so it cannot even come back scrubbed:
        await _world.ArmStubDoctorAsync("echo-key");
        try
        {
            var ok = await _world.ModelsAsync(OpenAIFixture.CallerKeyRaw);
            Assert.Equal(200, ok.Status);
            Assert.Contains("stub-mini", ok.Body, StringComparison.Ordinal);
            Assert.Contains("Bearer [redacted]", ok.Body, StringComparison.Ordinal);
            Assert.DoesNotContain(OpenAIFixture.StubApiKey, ok.Body, StringComparison.Ordinal);
            Assert.DoesNotContain(
                OpenAIFixture.CallerSideBearer, ok.Body, StringComparison.Ordinal);
        }
        finally
        {
            await _world.ArmStubDoctorAsync(doctor: null);
        }
    }
}

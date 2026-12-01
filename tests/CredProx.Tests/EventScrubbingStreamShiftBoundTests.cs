using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Audit lead 11 (NEEDS-VALIDATION §7): when a vendor pushes many tiny SSE events fast,
/// one buffer load holds hundreds of whole events, and the caller drains them one read
/// at a time. The scrubber must not pay for the whole remaining buffer on every emitted
/// event — the per-emit down-shift made the work quadratic in one coalesced load
/// (super-linear CPU on a single vendor stream, the row's fix-if-local condition). The
/// bound is pinned on the scrubber's own shift counter, not wall time: a timing budget
/// cell flakes on this host, the counter does not. The byte-perfect cell guards the
/// cursor refactor: scrubbed output must stay identical across fill and compaction
/// boundaries, secret included.
/// </summary>
public sealed class EventScrubbingStreamShiftBoundTests
{
    private const string Secret = "zqx-vendor-secret";
    private const int Events = 2000;
    private const int EventBytes = 38; // "data: evt-NNNNNN <secret 17B> y\n\n" = 6+4+6+1+17+2+2

    private static byte[] CoalescedRaw()
    {
        var sb = new StringBuilder();
        for (var i = 0; i < Events; i++)
        {
            sb.Append("data: evt-").Append(i.ToString("D6")).Append(' ').Append(Secret).Append(" y\n\n");
        }

        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static async Task<(byte[] Scrubbed, long ShiftBytes)> DrainAsync()
    {
        var raw = CoalescedRaw();
        await using var stream = new EventScrubbingStream(new MemoryStream(raw), [Secret]);
        using var sink = new MemoryStream();
        var buffer = new byte[4096];
        while (await stream.ReadAsync(buffer) is var read && read != 0)
        {
            sink.Write(buffer, 0, read);
        }

        return (sink.ToArray(), stream.PendingShiftBytes);
    }

    [Fact]
    public async Task CoalescedTinyEvents_ShiftWorkStaysLinearNotQuadratic()
    {
        var (scrubbed, shift) = await DrainAsync();
        var raw = (long)Events * EventBytes;

        // Linear bound with headroom: fill compaction may move the window a small number
        // of times, so a few multiples of the raw stream is fair. The quadratic per-emit
        // down-shift overshoots by hundreds of times (quadratic sum over ~1600 events held
        // in the first 32 KiB fill alone).
        Assert.True(
            shift <= (4 * raw) + 65_536,
            $"pending shifted {shift} bytes for {raw} raw bytes across {Events} coalesced events — per-event full-remainder down-shift, NV7");
        Assert.False(scrubbed.AsSpan().IndexOf("zqx-vendor-secret"u8) >= 0); // the drain scrubbed
    }

    [Fact]
    public async Task CoalescedTinyEvents_ScrubbedOutputIsBytePerfectAcrossFills()
    {
        var (scrubbed, _) = await DrainAsync();
        var text = Encoding.UTF8.GetString(scrubbed);

        // Every event survives, in order, with the secret replaced and the framing intact:
        // the shape the cursor/compaction refactor must reproduce byte for byte.
        var parts = text.Split("\n\n", StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(Events, parts.Length);
        for (var i = 0; i < Events; i++)
        {
            Assert.Equal($"data: evt-{i:D6} [redacted] y", parts[i]);
        }
    }
}

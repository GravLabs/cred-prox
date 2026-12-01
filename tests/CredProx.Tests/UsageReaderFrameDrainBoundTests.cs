using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Audit lead 12 (NEEDS-VALIDATION §6): the SSE usage readers frame events out of a
/// 64 KiB buffer, and a vendor burst of tiny events fills one delivered chunk with
/// thousands of whole terminators. The old drain copied the entire remainder down for
/// every consumed event — quadratic work per chunk, on the response copy path that also
/// serves the caller. The bound is pinned on the readers' own frame-copy counters, the
/// witness shape UsageJsonWalker.BytesScanned established for the JSON path (M56 F-2):
/// byte counts do not flake on a shared host, timing budgets do. The frame is
/// observation-only (metering never changes caller bytes), so the bound and the reader
/// state are what this cell pins.
/// </summary>
public sealed class UsageReaderFrameDrainBoundTests
{
    private const int TotalBytes = 1024 * 1024;
    private const int ChunkBytes = 64 * 1024;

    private static byte[] Burst(string terminator)
    {
        var raw = new byte[TotalBytes];
        var t = Encoding.UTF8.GetBytes(terminator);
        for (var i = 0; i + t.Length <= TotalBytes; i += t.Length)
        {
            t.AsSpan().CopyTo(raw.AsSpan(i));
        }

        return raw;
    }

    [Theory]
    [InlineData("\n\n")]
    [InlineData("\r\n\r\n")]
    public void FrameDrain_CopyWorkStaysLinearAcrossVendorBursts(string terminator)
    {
        foreach (var kind in new[] { "anthropic", "openai" })
        {
            IUsageReader reader = kind == "openai" ? new OpenAiSseUsageReader() : new AnthropicSseUsageReader();
            var raw = Burst(terminator);
            for (var offset = 0; offset < raw.Length; offset += ChunkBytes)
            {
                var len = Math.Min(ChunkBytes, raw.Length - offset);
                reader.Observe(raw.AsSpan(offset, len), offset + len == raw.Length);
            }

            var copies = reader switch
            {
                AnthropicSseUsageReader a => a.FrameCopyBytes,
                OpenAiSseUsageReader o => o.FrameCopyBytes,
                _ => throw new InvalidOperationException(reader.Format),
            };

            // Linear bound with generous headroom: cursor compaction may move the window
            // about once per delivered chunk. The per-event full-remainder copy overshoots
            // by thousands of times (per 64 KiB chunk: ~16k events × ~32 KiB each).
            Assert.True(
                copies <= (2 * (long)TotalBytes) + 65_536,
                $"{reader.Format}: frame moved {copies} bytes for {TotalBytes} observed bytes of {terminator.Replace("\r", "\\r").Replace("\n", "\\n")} burst — per-event full-remainder drain copy, NV6");
            Assert.Null(reader.InputTokens); // empty events stay unmetered before and after
        }
    }
}

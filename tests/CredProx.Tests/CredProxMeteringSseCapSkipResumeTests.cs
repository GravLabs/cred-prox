using System.Text;
using CredProx;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// M56 slice 1c cluster 2 (both SSE readers): the oversized-event skip-and-resume cap
/// family — the survivors of the Part 4 run that the CRLF cluster left open. The pin
/// that makes this family killable is a skipped event whose bytes ARE valid metered
/// JSON (a usage event padded with a large whitespace string value): correctly the
/// reader must never meter it — the cap skips it whole — while a reader whose skip
/// arming, held tail, or resume advance is broken parses or re-scans it and emits its
/// counts. Plus the byte-by-byte terminator delivery through skip mode (every held /
/// fresh split of the 3-byte tail) and the exact-cap fill followed by a terminator in
/// the next chunk.
/// </summary>
public sealed class CredProxMeteringSseCapSkipResumeTests
{
    private const string Oc = """data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":null}]}""";
    private const string Ou = """data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","created":1,"model":"m","choices":[],"usage":{"completion_tokens":32,"prompt_tokens":13,"total_tokens":45}}""";
    private const string As = """data: {"type":"message_start","message":{"usage":{"input_tokens":100,"output_tokens":1}}}""";
    private const string Ad = """data: {"type":"message_delta","usage":{"output_tokens":25}}""";

    private static IUsageReader New(string kind) =>
        kind == "openai" ? new OpenAiSseUsageReader() : new AnthropicSseUsageReader();

    private static string Prefix(string kind) => kind == "openai" ? Oc : As;
    private static string Tail(string kind) => kind == "openai" ? Ou + "\n\n" : Ad + "\n\n";
    private static long ExpIn(string kind) => kind == "openai" ? 13 : 100;
    private static long ExpOut(string kind) => kind == "openai" ? 32 : 25;
    private static int Cap(string kind) =>
        kind == "openai" ? OpenAiSseUsageReader.MaxEventBytes : AnthropicSseUsageReader.MaxEventBytes;

    // A usage event that is VALID JSON but larger than the cap: padding rides inside a
    // string value so the JSON stays well-formed at any pad size. Correct behavior:
    // cap hit -> skip -> NEVER metered. A reader that fails to skip parses it and emits
    // 13/32 (openai) or 25 (anthropic).
    private static string PaddedUsage(string kind)
    {
        var pad = new string(' ', Cap(kind) + 128);
        return kind == "openai"
            ? "data: {\"id\":\"chatcmpl-abc\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"m\",\"choices\":[],\"usage\":{\"completion_tokens\":32,\"prompt_tokens\":13,\"total_tokens\":45,\"pad\":\""
              + pad + "\"}}"
            : "data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":25,\"pad\":\"" + pad + "\"}}";
    }

    private static (long? In, long? Out) Feed(IUsageReader reader, string text)
    {
        reader.Observe(Encoding.UTF8.GetBytes(text), endOfStream: true);
        return (reader.InputTokens, reader.OutputTokens);
    }

    private static (long? In, long? Out) FeedChunks(IUsageReader reader, string[] chunks)
    {
        for (var i = 0; i < chunks.Length; i++)
        {
            reader.Observe(Encoding.UTF8.GetBytes(chunks[i]), endOfStream: i == chunks.Length - 1);
        }

        return (reader.InputTokens, reader.OutputTokens);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void OversizedValidJson_IsSkipped_NeverMetered(string kind)
    {
        // Cap hit inside a VALID usage event: the skip must drop it. A reader whose
        // skip-arming boolean or cap check is mutated parses and meters it instead.
        var (input, output) = Feed(New(kind), PaddedUsage(kind) + "\n\n");
        Assert.Null(input);
        Assert.Null(output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void OversizedValidJson_SkipEndsAtTerminator_FollowingEventMetered(string kind)
    {
        // The skip must end exactly at the terminator and resume reading normally:
        // the following well-formed events meter, the oversized one does not.
        var (input, output) = Feed(
            New(kind),
            PaddedUsage(kind) + "\n\n" + Prefix(kind) + "\n\n" + Tail(kind));
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void SkipTerminator_DeliveredOneBytePerChunk_TailSplitsDecideMetering(string kind)
    {
        // Skip mode's held tail fed one byte at a time: each of the 3 held / fresh
        // splits of \r\n\r\n must keep the right bytes; a mis-selected tail loses the
        // terminator and swallows the following events (no metering).
        var giant = "data: {" + new string('y', Cap(kind) * 2);
        var (input, output) = FeedChunks(
            New(kind),
            [
                Prefix(kind) + "\n\n",
                giant,
                "\r", "\n", "\r", "\n",
                Prefix(kind) + "\n\n" + Tail(kind),
            ]);
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void DoubleBoundary_BetweenEvents_MeteringUnchanged(string kind)
    {
        // \n\n\n\n between two events: two boundaries, one empty event between them,
        // dropped by the empty-line rule. The scan-miss guard at index 0 must not
        // reinterpret the boundary that sits at the scan start.
        var (input, output) = Feed(New(kind), Prefix(kind) + "\n\n\n\n" + Tail(kind));
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void OversizedValidJson_NoTerminatorAtStreamEnd_StaysUnmetered(string kind)
    {
        // End of stream while still skipping: the end-of-stream parse attempt is for a
        // TRAILING PARTIAL event only — a reader in skip mode must not parse it.
        var (input, output) = Feed(New(kind), PaddedUsage(kind));
        Assert.Null(input);
        Assert.Null(output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void ExactCapFill_TerminatorInNextChunk_ThenFollowingEventsMetered(string kind)
    {
        // An event of EXACTLY MaxEventBytes bytes (cap armed before its terminator
        // arrives): the skip consumes the terminator in the next chunk and reading
        // resumes cleanly after it.
        var exact = "data: " + new string('q', Cap(kind) - 6);
        var (input, output) = FeedChunks(
            New(kind),
            [exact, "\n\n" + Prefix(kind) + "\n\n" + Tail(kind)]);
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void OversizedEvent_DataLineAfterTheCapPoint_IsSkippedWhole(string kind)
    {
        // One logical event whose first MaxEventBytes bytes are filler and whose TAIL
        // is a valid data line, terminated at the end: the cap skips the event WHOLE,
        // so the inner valid-looking fragment is never parsed. A reader whose skip
        // arming is broken treats the post-cap fragment as a fresh event and meters
        // the usage line inside the oversized event.
        var filler = new string('y', Cap(kind));
        var usageLine = kind == "openai" ? Ou : Ad;
        var (input, output) = Feed(New(kind), filler + "\n" + usageLine + "\n\n");
        Assert.Null(input);
        Assert.Null(output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void UnderfilledFrame_OversizedNextChunk_CapsAtTheFrameNotBeyond(string kind)
    {
        // A frame left 3/4 full by a boundary-free chunk, then a second chunk larger
        // than the remaining room: correct take fills the frame EXACTLY (and the cap
        // skip then runs); a room arithmetic that adds _length instead of subtracting
        // it tries to copy past the frame end and throws. After the cap, the skip
        // resumes at the terminator and the following usage event meters normally.
        var cap = Cap(kind);
        var part1 = "data: {" + new string('y', (cap * 3 / 4) - 8);
        var part2 = new string('y', cap) + "\n\n" + Tail(kind);
        var (input, output) = FeedChunks(New(kind), [part1, part2]);
        if (kind == "anthropic")
        {
            // Tail alone: message_delta with no message_start, input never set.
            Assert.Null(input);
            Assert.Equal(25, output);
            return;
        }

        Assert.Equal(13, input);
        Assert.Equal(32, output);
    }
}

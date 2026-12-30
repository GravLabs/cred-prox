using System.Text;
using CredProx;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// cluster 1 (CRLF event-terminator framing, both SSE readers): the cells the
/// 1b mutation run proved missing. The five boundary spellings were already covered as
/// whole-buffer feeds; what was NOT covered is where the multi-byte terminators get decided —
/// the exact-buffer-end guards of BoundaryLengthAt (a scan window that ENDS mid-terminator
/// must hold, not read past the slice), a terminator split across chunk edges at every split
/// point of the 3- and 4-byte spellings, sequences that LOOK like a terminator but are not
/// (the CR branches must not fire on \n\rZ / \r\nZ / \r\n\rZ), CRLF-separated final events
/// without a trailing terminator (the line-split and \r-trim path), a leading empty line,
/// and CRLF terminators on an oversized skipped event (the skip-tail path). Several keys
/// are deliberately NOT killable and named in the ledger as equivalent fallbacks, per the
/// checker's bar.
/// </summary>
public sealed class CredProxMeteringSseCrlfFramingTests
{
    private const string Oc = """data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","created":1,"model":"m","choices":[{"index":0,"delta":{"content":"OK"},"finish_reason":null}]}""";
    private const string Ou = """data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","created":1,"model":"m","choices":[],"usage":{"completion_tokens":32,"prompt_tokens":13,"total_tokens":45}}""";
    private const string Od = "data: [DONE]";
    private const string As = """data: {"type":"message_start","message":{"usage":{"input_tokens":100,"output_tokens":1}}}""";
    private const string Ad = """data: {"type":"message_delta","usage":{"output_tokens":25}}""";

    private static IUsageReader New(string kind) =>
        kind == "openai" ? new OpenAiSseUsageReader() : new AnthropicSseUsageReader();

    // The event tail whose counts the assertions expect: OpenAI counts from the usage-only
    // event (13/32); Anthropic from message_start + message_delta (100/25).
    private static string Tail(string kind) => kind == "openai" ? Ou + "\n\n" : Ad + "\n\n";
    private static string Prefix(string kind) => kind == "openai" ? Oc : As;
    // Values carried by Prefix(kind) itself: OpenAI's content event carries none;
    // Anthropic's message_start already set input 100 before any glue can corrupt the
    // delta; its output_tokens is a placeholder, so output stays unmetered without a delta.
    private static long? PrefixIn(string kind) => kind == "openai" ? null : 100;
    private static long? PrefixOut(string kind) => null;
    private static long ExpIn(string kind) => kind == "openai" ? 13 : 100;
    private static long ExpOut(string kind) => kind == "openai" ? 32 : 25;
    private static int Cap(string kind) =>
        kind == "openai" ? OpenAiSseUsageReader.MaxEventBytes : AnthropicSseUsageReader.MaxEventBytes;
    private static string Giant(string kind) =>
        "data: {\"x\":" + new string('y', Cap(kind)) + "}";

    // The CR splitter's arms only die if a terminator actually splits across
    // chunks: feed the whole event one byte at a time so the lone-CR, CR+LF and
    // LF branches are each walked mid-decision.
    [Theory]
    [InlineData("openai", "\r")]
    [InlineData("openai", "\n")]
    [InlineData("anthropic", "\r")]
    [InlineData("anthropic", "\n")]
    public void LineSplitter_TerminatorsSplitAcrossChunks_StillMeter(string kind, string separator)
    {
        var reader = New(kind);
        var bytes = Encoding.UTF8.GetBytes(Prefix(kind) + separator + Tail(kind));
        for (var i = 0; i < bytes.Length; i++)
        {
            reader.Observe(bytes.AsSpan(i, 1), endOfStream: i == bytes.Length - 1);
        }

        Assert.Equal(ExpIn(kind), reader.InputTokens);
        Assert.Equal(ExpOut(kind), reader.OutputTokens);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void CrOnlyEventTerminators_MeterTheEvent(string kind)
    {
        var reader = New(kind);
        var (inn, outt) = Feed(reader, Prefix(kind) + "\r\r" + Tail(kind).Replace("\n\n", "\r\r"));

        Assert.Equal(ExpIn(kind), inn);
        Assert.Equal(ExpOut(kind), outt);
    }

    // Lines inside one event end at LF, CRLF or a lone CR. The data line sits first, in the
    // middle and last, beside a comment and an event-name line, so a splitter that misses
    // a lone CR (or takes the later of CR and LF) glues the data line to its neighbour and
    // the event no longer meters.
    [Theory]
    [InlineData("openai", "\r", "\r")]
    [InlineData("anthropic", "\r", "\r")]
    [InlineData("openai", "\n", "\n")]
    [InlineData("anthropic", "\n", "\n")]
    [InlineData("openai", "\r\n", "\r\n")]
    [InlineData("anthropic", "\r\n", "\r\n")]
    [InlineData("openai", "\r", "\n")]
    [InlineData("anthropic", "\r", "\n")]
    [InlineData("openai", "\n", "\r")]
    [InlineData("anthropic", "\n", "\r")]
    public void LinesInsideAnEvent_SplitAtLfCrlfAndLoneCr(string kind, string first, string second)
    {
        var data = kind == "openai" ? Ou : Ad;
        string[] layouts =
        [
            ": keep-alive" + first + "event: usage" + second + data,
            ": keep-alive" + first + data + second + "event: usage",
            data + first + ": keep-alive" + second + "event: usage",
        ];

        foreach (var layout in layouts)
        {
            var reader = New(kind);
            reader.Observe(Encoding.UTF8.GetBytes(layout + "\n\n"), endOfStream: true);

            Assert.Equal(ExpOut(kind), reader.OutputTokens);
        }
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
    public void LeadingCrlfBoundary_EventsStartCleanly(string kind)
    {
        // \n\r\n as the very first bytes: the 3-byte spelling must be taken AT index 0.
        // The \r-branch fallback (one byte later) corrupts the next event ("ata:..."),
        // so a reader that cannot see the \n\r\n spelling loses the counts.
        var (input, output) = Feed(New(kind), "\n\r\n" + Prefix(kind) + "\n\n" + Tail(kind));
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void NCrN_SplitAtTheR_ChunkEdgeIsHeldNotReadPast(string kind)
    {
        // Chunk 1's scan window ENDS at the \r of a \n\r\n terminator: the i+2 guard must
        // hold the terminator across the edge. An off-by-one guard reads past the slice
        // (throw) instead of waiting for the \n.
        var (input, output) = FeedChunks(
            New(kind),
            [Prefix(kind) + "\n\r", "\n" + Tail(kind)]);
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void NCrFollowedByOtherByte_IsNotABoundary_GluedLineIsNotData(string kind)
    {
        // \n\rZ is not a terminator: the \n ends the current line, and the stray \rZ GLUES
        // onto the next data line ("\rZdata:..." is not a data field). The fail-closed
        // contract: the corrupted event reports nothing. A reader that wrongly treats
        // \n\rZ as a 3-byte terminator cuts before the garbage and happily counts the
        // glued event — that fail-open difference is what this cell pins.
        var (input, output) = Feed(New(kind), Prefix(kind) + "\n\rZ" + Tail(kind));
        Assert.Equal(PrefixIn(kind), input);
        Assert.Equal(PrefixOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void CrlfLf_SplitAfterThePair_ChunkEdgeIsHeldNotReadPast(string kind)
    {
        // Chunk 1 ends exactly with "\r\n": the i+2 guard of the \r-branch must hold.
        var (input, output) = FeedChunks(
            New(kind),
            [Prefix(kind) + "\r\n", "\n" + Tail(kind)]);
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void CrlfFollowedByOtherByte_IsNotABoundary_GluedLineIsNotData(string kind)
    {
        // Same fail-closed pin for \r\nZ: not a 3-byte terminator; the Z glues onto the
        // next data line and the glued line contributes nothing (prefix values stand).
        var (input, output) = Feed(New(kind), Prefix(kind) + "\r\nZ" + Tail(kind));
        Assert.Equal(PrefixIn(kind), input);
        Assert.Equal(PrefixOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void CrlfCrlf_SplitBeforeTheLastR_ChunkEdgeIsHeldNotReadPast(string kind)
    {
        // Chunk 1 ends exactly with "\r\n\r": the i+3 guard of the 4-byte spelling must hold.
        var (input, output) = FeedChunks(
            New(kind),
            [Prefix(kind) + "\r\n\r", "\n" + Tail(kind)]);
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void CrlfCrFollowedByOtherByte_IsNotABoundary_GluedLineIsNotData(string kind)
    {
        // Same fail-closed pin for \r\n\rZ: the 4-byte branch fires only on \r\n\r\n;
        // here the Z glues onto the next data line and the glued line counts for nothing.
        var (input, output) = Feed(New(kind), Prefix(kind) + "\r\n\rZ" + Tail(kind));
        Assert.Equal(PrefixIn(kind), input);
        Assert.Equal(PrefixOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void FinalEventNoTerminator_DataLineFirstThenCrlfTail(string kind)
    {
        // End-of-stream parse of a CRLF-terminated data line followed by another line:
        // each line is sliced at its own \n and the \r trimmed — the data payload stays
        // exactly the JSON.
        var (input, output) = Feed(New(kind), Tail(kind)[..^2] + "\r\nid: 7");
        if (kind == "anthropic")
        {
            // DeltaEvent alone: no message_start, so input was never set.
            Assert.Null(input);
            Assert.Equal(25, output);
            return;
        }

        Assert.Equal(13, input);
        Assert.Equal(32, output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void FinalEventNoTerminator_CrlfFieldLineThenDataLine(string kind)
    {
        // The data line is the SECOND line: the position advance must move by lineEnd+1,
        // not to the buffer end, or the second line is never parsed.
        var (input, output) = Feed(New(kind), "id: 7\r\n" + Tail(kind)[..^2]);
        if (kind == "anthropic")
        {
            Assert.Null(input);
            Assert.Equal(25, output);
            return;
        }

        Assert.Equal(13, input);
        Assert.Equal(32, output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void LeadingEmptyLineInEvent_SkippedWithoutReadingIndexZero(string kind)
    {
        // A CR-fallback cut can leave a leading empty line: the empty/comment test must
        // short-circuit on length before reading line[0].
        var (input, output) = Feed(New(kind), "\n" + Tail(kind));
        if (kind == "anthropic")
        {
            Assert.Null(input);
            Assert.Equal(25, output);
            return;
        }

        Assert.Equal(13, input);
        Assert.Equal(32, output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void OversizedEvent_CrlfTerminator_ThenFollowingEventsMetered(string kind)
    {
        var (input, output) = Feed(New(kind), Giant(kind) + "\r\n\r\n" + Prefix(kind) + "\n\n" + Tail(kind));
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void OversizedEvent_CrlfTerminatorSplitAcrossChunks_ThenMetered(string kind)
    {
        // Skip mode: the 4-byte terminator splits \r\n | \r\n across the chunk edge;
        // the three held bytes plus the new two must recognise it (TryFindBoundary tail path).
        var (input, output) = FeedChunks(
            New(kind),
            [Giant(kind) + "\r\n", "\r\n" + Prefix(kind) + "\n\n" + Tail(kind)]);
        Assert.Equal(ExpIn(kind), input);
        Assert.Equal(ExpOut(kind), output);
    }
}

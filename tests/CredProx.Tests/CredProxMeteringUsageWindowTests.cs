using System.Text;
using CredProx;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// M56 slice 1d cluster U (both SSE readers + both JSON readers): the cells the 1b mutation run
/// proved missing in the exact-name / zero-count / drain-window / event-line-parse families.
/// Zero and negative counts are not reports on any reader; an EMPTY event between two real events
/// (two terminators back to back) must be consumed, not mistaken for "no boundary" — a reader that
/// refuses a boundary found at index 0 loses every event behind it; a colon-less line (SSE comment
/// or bare keep-alive) must be skipped, not crash or swallow the usage line behind it; an event that
/// OPENS with an empty line (three terminators before it) must still parse; and on the OpenAI SSE
/// reader the scan window must stop at the valid length — stale frame bytes past it (a longer
/// predecessor event left them there) must never complete a ghost terminator. Several survivors in
/// these families are deliberately NOT killable and named in the ledger as single-mutant
/// equivalents, per the checker's bar.
/// </summary>
public sealed class CredProxMeteringUsageWindowTests
{
    private const string Ou = """data: {"id":"chatcmpl-abc","object":"chat.completion.chunk","created":1,"model":"m","choices":[],"usage":{"completion_tokens":32,"prompt_tokens":13}}""";
    private const string Ad = """data: {"type":"message_delta","usage":{"output_tokens":25}}""";
    private const string Ping = """data: {"type":"ping"}""";

    private static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    private static (long? In, long? Out) Feed(IUsageReader reader, string text)
    {
        reader.Observe(B(text), endOfStream: true);
        return (reader.InputTokens, reader.OutputTokens);
    }

    private static (long? In, long? Out) FeedChunks(IUsageReader reader, string[] chunks)
    {
        for (var i = 0; i < chunks.Length; i++)
        {
            reader.Observe(B(chunks[i]), endOfStream: i == chunks.Length - 1);
        }

        return (reader.InputTokens, reader.OutputTokens);
    }

    // C1 — zero and negative counts are not reports (never drive a counter, never set it).
    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void ZeroAndNegativeCounts_Json_StayUnmetered(string kind)
    {
        IUsageReader reader = kind == "openai"
            ? new OpenAiJsonUsageReader()
            : new AnthropicJsonUsageReader();
        var json = kind == "openai"
            ? """{"usage":{"prompt_tokens":-3,"completion_tokens":0}}"""
            : """{"usage":{"input_tokens":0,"output_tokens":-5}}""";
        var (input, output) = Feed(reader, json);
        Assert.Null(input);
        Assert.Null(output);
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void ZeroAndNegativeCounts_Sse_StayUnmetered(string kind)
    {
        IUsageReader reader = kind == "openai"
            ? new OpenAiSseUsageReader()
            : new AnthropicSseUsageReader();
        var evt = kind == "openai"
            ? """data: {"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[],"usage":{"completion_tokens":0,"prompt_tokens":-7}}"""
            : """data: {"type":"message_delta","usage":{"output_tokens":0}}""";
        var (input, output) = Feed(reader, evt + "\n\n");
        Assert.Null(input);
        Assert.Null(output);
    }

    // C2 — two terminators in a row: the EMPTY event between them is consumed; the usage event
    // behind it still meters. A reader that treats a boundary found at index 0 as "no boundary"
    // stalls here and loses the counts.
    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void EmptyEventBetweenTerminators_WholeFeed_CountsSurvive(string kind)
    {
        IUsageReader reader = kind == "openai"
            ? new OpenAiSseUsageReader()
            : new AnthropicSseUsageReader();
        var tail = kind == "openai" ? Ou : Ad;
        var (input, output) = Feed(reader, Ping + "\n\n\n\n" + tail + "\n\n");
        if (kind == "openai")
        {
            Assert.Equal(13, input);
            Assert.Equal(32, output);
        }
        else
        {
            Assert.Null(input);
            Assert.Equal(25, output);
        }
    }

    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void EmptyEventBetweenTerminators_Chunked_CountsSurvive(string kind)
    {
        IUsageReader reader = kind == "openai"
            ? new OpenAiSseUsageReader()
            : new AnthropicSseUsageReader();
        var tail = kind == "openai" ? Ou : Ad;
        // The second terminator of the empty event's pair arrives in the next chunk: the empty
        // event's boundary then sits at index 0 of the frame.
        var (input, output) = FeedChunks(
            reader,
            [Ping + "\n\n\n", "\n" + tail + "\n\n"]);
        if (kind == "openai")
        {
            Assert.Equal(13, input);
            Assert.Equal(32, output);
        }
        else
        {
            Assert.Null(input);
            Assert.Equal(25, output);
        }
    }

    // C3 — a colon-less line inside an event (bare keep-alive / comment) is skipped without
    // throwing; the data line behind it still meters. (A guard that evaluates the field-name
    // slice for a colon-less line throws here instead.)
    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void ColonLessLineInEvent_SkippedNotCrashed_UsageSurvives(string kind)
    {
        IUsageReader reader = kind == "openai"
            ? new OpenAiSseUsageReader()
            : new AnthropicSseUsageReader();
        var tail = kind == "openai" ? Ou : Ad;
        var (input, output) = Feed(reader, "keepalive\n" + tail + "\n\n");
        if (kind == "openai")
        {
            Assert.Equal(13, input);
            Assert.Equal(32, output);
        }
        else
        {
            Assert.Null(input);
            Assert.Equal(25, output);
        }
    }

    // C4 — an event that OPENS with an empty line (three terminators before the data line): the
    // empty first line is skipped and the data line still parses. A line-split that treats a
    // newline at offset 0 like "no newline" swallows the whole event here.
    [Theory]
    [InlineData("openai")]
    [InlineData("anthropic")]
    public void LeadingEmptyLineInEvent_UsageStillParses(string kind)
    {
        IUsageReader reader = kind == "openai"
            ? new OpenAiSseUsageReader()
            : new AnthropicSseUsageReader();
        var tail = kind == "openai" ? Ou : Ad;
        var (input, output) = Feed(reader, "\n\n\n" + tail + "\n\n");
        if (kind == "openai")
        {
            Assert.Equal(13, input);
            Assert.Equal(32, output);
        }
        else
        {
            Assert.Null(input);
            Assert.Equal(25, output);
        }
    }

    // C5 — the scan window is the valid length, not the valid length plus the resume offset.
    // A long predecessor event left a stale single \n in the frame exactly where this cell needs
    // it; the next chunk ENDS its window on a single \n. A window widened by the resume offset
    // reads the stale byte as a second terminator and cuts the event (or dies on the negative
    // shift length). The real terminator arrives with the third chunk; the usage event spans two
    // data lines and its LAST positive values stand.
    [Fact]
    public void StaleFrameBytePastWindow_CannotFakeATerminator_LastPositiveValuesStand()
    {
        var reader = new OpenAiSseUsageReader();
        var line1 = """data: {"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":9}}""";
        var line2 = """data: {"choices":[],"usage":{"prompt_tokens":500,"completion_tokens":600}}""";

        // Split line1 mid-token so no boundary exists inside the first two chunks, and pad the
        // predecessor event so its OWN internal single \n lands at the exact frame offset where
        // chunk 2's window will end (offset = P.Length + chunk2.Length in the shifted frame).
        var head = line1[..12];
        var chunk2 = line1[12..] + "\n";
        var padNl = head.Length + chunk2.Length; // absolute frame offset of the ghost pair's stale byte
        var predecessor = "data: " + new string('x', padNl - 7) + "\n" + new string('y', 60);

        var (input, output) = FeedChunks(
            reader,
            [predecessor + "\n\n" + head, chunk2, line2 + "\n\n"]);
        Assert.Equal(500, input);
        Assert.Equal(600, output);
    }
}

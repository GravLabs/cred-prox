using System.Text;
using CredProx;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Security pass F-8 (found by the SSE fuzz targets, not by hand): a usage event whose token
/// field holds a non-number aborts the response. JsonElement.TryGetInt64 returns false only
/// for a range overflow — a value whose kind is String, Null, True/False, Array or Object
/// THROWS InvalidOperationException (documented BCL behaviour), and both SSE readers caught
/// JsonException only. The guard mirrors UsageJsonWalker, which meters only Number tokens: a
/// value-kind mismatch is not a report — the field stays as it was, its sibling fields are
/// untouched, and nothing escapes the reader. The fuzz corpus keeps seed3 (the string and
/// null shapes) plus the 23 container crash reproducers of the first container leg, and
/// feed-corpus.sh feeds every one on stdin as the fully-green regression witness.
/// </summary>
public sealed class CredProxSecPassSseValueKindTests
{
    private static (long? In, long? Out) FeedOpenAi(string text)
    {
        var reader = new OpenAiSseUsageReader();
        reader.Observe(Encoding.UTF8.GetBytes(text), endOfStream: true);
        return (reader.InputTokens, reader.OutputTokens);
    }

    private static (long? In, long? Out) FeedAnthropic(string text)
    {
        var reader = new AnthropicSseUsageReader();
        reader.Observe(Encoding.UTF8.GetBytes(text), endOfStream: true);
        return (reader.InputTokens, reader.OutputTokens);
    }

    private static string OpenAiUsage(string usageBody) =>
        "data: {\"id\":\"x\",\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{" + usageBody + "}}\n\n";

    private static string AnthropicDelta(string usageBody) =>
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{" + usageBody + "}}\n\n";

    // The seed3 shapes verbatim: OpenAI first a null usage, then a string prompt count whose
    // numeric sibling must still count; Anthropic a string output count beside a good input.
    [Fact]
    public void OpenAi_Seed3Replay_StringPromptCountIsNotAReport_SiblingStands()
    {
        var (input, output) = FeedOpenAi(
            "data: {\"choices\":[],\"usage\":null}\n\n" + OpenAiUsage("\"prompt_tokens\":\"abc\",\"completion_tokens\":9"));
        Assert.Null(input);
        Assert.Equal(9, output);
    }

    [Fact]
    public void Anthropic_Seed3Replay_StringOutputCountIsNotAReport_InputStands()
    {
        var (input, output) = FeedAnthropic(
            "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":\"abc\",\"input_tokens\":2}}\n\n");
        Assert.Equal(2, input);
        Assert.Null(output);
    }

    // The first container-leg crash reproducer's usage line: the hostile body keeps its
    // mutation noise ("completiens"), only the numeric field may move the meter.
    [Fact]
    public void OpenAi_CrashReproducerFirstInput_CountsOnlyTheNumber()
    {
        var (input, output) = FeedOpenAi(
            "event: done\ndata: {\"choices\":[],\"usage\":{\"prompt_tokens\":\"abc\",\"completiens\":7,\"completion_tokens\":9}}\n: kee\ndata\n");
        Assert.Null(input);
        Assert.Equal(9, output);
    }

    // Every non-Number kind, and a fractional number (a Number TryGetInt64 declines), must be
    // declined — never thrown, never stored — on each field of each reader.
    public static readonly TheoryData<string> NonNumberKinds = new()
    {
        "\"abc\"", "null", "true", "[1,2]", "{\"n\":1}", "12.5",
    };

    [Theory]
    [MemberData(nameof(NonNumberKinds))]
    public void OpenAi_NonNumberInputKind_LeavesFieldAloneAndCountsTheSibling(string kind)
    {
        var (input, output) = FeedOpenAi(OpenAiUsage("\"prompt_tokens\":" + kind + ",\"completion_tokens\":5"));
        Assert.Null(input);
        Assert.Equal(5, output);
    }

    [Theory]
    [MemberData(nameof(NonNumberKinds))]
    public void OpenAi_NonNumberOutputKind_LeavesFieldAloneAndCountsTheSibling(string kind)
    {
        var (input, output) = FeedOpenAi(OpenAiUsage("\"prompt_tokens\":7,\"completion_tokens\":" + kind));
        Assert.Equal(7, input);
        Assert.Null(output);
    }

    [Theory]
    [MemberData(nameof(NonNumberKinds))]
    public void Anthropic_NonNumberInputKind_LeavesFieldAloneAndCountsTheSibling(string kind)
    {
        var (input, output) = FeedAnthropic(AnthropicDelta("\"input_tokens\":" + kind + ",\"output_tokens\":4"));
        Assert.Null(input);
        Assert.Equal(4, output);
    }

    [Theory]
    [MemberData(nameof(NonNumberKinds))]
    public void Anthropic_NonNumberOutputKind_LeavesFieldAloneAndCountsTheSibling(string kind)
    {
        var (input, output) = FeedAnthropic(AnthropicDelta("\"input_tokens\":3,\"output_tokens\":" + kind));
        Assert.Equal(3, input);
        Assert.Null(output);
    }
}

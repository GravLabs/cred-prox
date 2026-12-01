using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Text;
using CredProx;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// M56 slice 3 (internal security pass, review half): attack cells on the M50/M54 usage
/// readers and the usage peek, from the position that the upstream vendor is hostile or
/// compromised. These cells pin the behaviour the pass measured so the findings in
/// docs/evaluation/security-pass.md cite a run rather than an argument:
/// (1) the F-1 ceiling: a single reported token field above
/// <see cref="CredProxMeteringOptions.MaxReportedTokensPerField"/> (default 100,000,000)
/// is refused — never clamped, because a clamp would still bill a fake number — and
/// counted in <c>credprox.usage.rejected_reports</c> with the fixed reason tag; at or
/// below the ceiling a report is metered verbatim (SEC-F-1, closed by F-1);
/// (2) inflation is bounded to one report per response (last positive wins on the SSE pair,
/// first <c>usage</c> object wins on the JSON pair), so the exposure per response is one
/// report, not a sum;
/// (3) a reader that throws costs the whole response its token count with no diagnostic of
/// any kind — the peek's catch swallows and stops feeding, and the counters simply stay null
/// (SEC-F-3);
/// (4) the SEC-F-2 re-walk is closed by M56 F-2: the JSON readers are single-pass, so the
/// cost of a drip-fed body is linear in bytes no matter where the upstream cuts the stream.
/// The scaling cell asserts the ratio between two chunk sizes stays near one; the absolute
/// cost at the configured window is measured once in the pass record, not asserted here,
/// because a wall-clock bound would be a flaky gate on a shared machine.
/// </summary>
[Collection(UsageMetricsIsolation.Name)]
public sealed class CredProxSecPassMeteringUsageTests
{
    private static byte[] B(string s) => Encoding.UTF8.GetBytes(s);

    // The explicit default pins the SHIPPED ceiling inside the cells: if the option
    // default moves, the flipped SEC-F-1 cells fail here rather than silently testing a
    // different bound than the released library enforces.
    private static IUsageReader NewReader(string kind, long ceiling = 100_000_000L) => kind switch
    {
        "openai-json" => new OpenAiJsonUsageReader(new CredProxMeteringOptions { MaxReportedTokensPerField = ceiling }),
        "anthropic-json" => new AnthropicJsonUsageReader(new CredProxMeteringOptions { MaxReportedTokensPerField = ceiling }),
        "openai-sse" => new OpenAiSseUsageReader(new CredProxMeteringOptions { MaxReportedTokensPerField = ceiling }),
        _ => (IUsageReader)new AnthropicSseUsageReader(new CredProxMeteringOptions { MaxReportedTokensPerField = ceiling }),
    };

    // Records every credprox.usage.rejected_reports measurement emitted during feed().
    // The counter carries only credprox.reason, so a listener cannot attribute a
    // measurement to this cell by tag. The merge flake at 9bde94b (Assert.Single here
    // saw an extra above_ceiling measurement) has one candidate emitter:
    // CredProxMeteringFeatureTests' refused-report cell, the only parallel cell that
    // emits this counter - identified, not confirmed: no natural reproduction in the
    // reviewer's probes, and the trx cannot attribute a measurement to a cell. The
    // non-attributable shape is pinned by
    // CredProxUsageMetricsIsolationTests. Isolation is the UsageMetricsIsolation
    // collection's no-parallelism, not a filter. The listener shape still comes from
    // CredProxMeteringInstrumentsTests, narrowed to one instrument.
    private static List<(long Value, string Reason)> CollectRejections(Action feed)
    {
        List<(long, string)> seen = [];
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (instrument.Name == "credprox.usage.rejected_reports")
                {
                    l.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
        {
            var reason = "";
            foreach (var tag in tags)
            {
                if (tag.Key == "credprox.reason")
                {
                    reason = tag.Value?.ToString() ?? "";
                }
            }

            seen.Add((value, reason));
        });
        listener.Start();
        feed();
        // No explicit stop: the listener is a counter with no batching, every Add() has
        // already fired its callback synchronously; the using-dispose closes it (the same
        // shape as CredProxMeteringInstrumentsTests).
        return seen;
    }

    // The literal is inlined rather than interpolated: with JSON's closing braces an
    // interpolated raw string would need a third '$' for the content braces to read as text.
    private static string ExtremeReport(string kind) => kind switch
    {
        "openai-json" => """{"usage":{"prompt_tokens":9223372036854775807,"completion_tokens":9223372036854775807}}""",
        "anthropic-json" => """{"usage":{"input_tokens":9223372036854775807,"output_tokens":9223372036854775807}}""",
        "openai-sse" => """data: {"id":"chatcmpl-x","choices":[],"usage":{"prompt_tokens":9223372036854775807,"completion_tokens":9223372036854775807}}""" + "\n\n",
        _ => """data: {"type":"message_start","message":{"usage":{"input_tokens":9223372036854775807}}}""" + "\n\n"
            + """data: {"type":"message_delta","usage":{"output_tokens":9223372036854775807}}""" + "\n\n",
    };

    // F-1 closes SEC-F-1's open exposure: the largest value inside the long range is now
    // REFUSED — refused means refused, the fields stay as if never reported, the value is
    // not clamped into them, and credprox.usage.rejected_reports counts one per field
    // with the fixed reason tag.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    [InlineData("openai-sse")]
    [InlineData("anthropic-sse")]
    public void ExtremeReportFromUpstream_IsRefusedNotClamped_AndCounted(string kind)
    {
        var reader = NewReader(kind);
        var seen = CollectRejections(() => reader.Observe(B(ExtremeReport(kind)), endOfStream: true));

        Assert.Null(reader.InputTokens);
        Assert.Null(reader.OutputTokens);
        Assert.Equal(2, reader.RejectedReportedFields);
        Assert.Equal(2, seen.Count);
        Assert.All(seen, s => Assert.Equal(1L, s.Value));
        Assert.All(seen, s => Assert.Equal("above_ceiling", s.Reason));
    }

    // F-1: the implausible is refused exactly like the extreme (10^15 input tokens is no
    // longer a report), while the ordinary sibling in the SAME object is still metered —
    // the refusal is per field, never a whole-report penalty.
    [Fact]
    public void ImplausibleButOrdinaryLooking_Report_IsRefusedNotClamped()
    {
        var reader = NewReader("openai-json");
        var seen = CollectRejections(() => reader.Observe(B("""{"usage":{"prompt_tokens":1000000000000000,"completion_tokens":1}}"""), endOfStream: true));

        Assert.Null(reader.InputTokens);
        Assert.Equal(1L, reader.OutputTokens);
        Assert.Equal(1, reader.RejectedReportedFields);
        Assert.Single(seen);
        Assert.Equal("above_ceiling", seen[0].Reason);
    }

    // SEC-F-1 bound: the exposure is ONE report per response. The SSE pair keeps the last
    // positive value (it never adds reports up), the JSON pair stops at the first closed
    // usage object, so a second report behind it is not counted.
    [Theory]
    [InlineData("openai-sse")]
    [InlineData("anthropic-sse")]
    public void RepeatedUpstreamReports_LastPositiveWins_NeverSummed(string kind)
    {
        // Ceiling lifted to long.MaxValue: this cell pins the never-summed stance F-1
        // kept, not the ceiling (the ceiling's own cells are below and in the flipped
        // SEC-F-1 pair above).
        var reader = NewReader(kind, long.MaxValue);
        var body = kind == "openai-sse"
            ? """data: {"id":"a","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}""" + "\n\n"
                + """data: {"id":"b","choices":[],"usage":{"prompt_tokens":9223372036854775807,"completion_tokens":9223372036854775807}}""" + "\n\n"
            : """data: {"type":"message_start","message":{"usage":{"input_tokens":1,"output_tokens":1}}}""" + "\n\n"
                + """data: {"type":"message_delta","usage":{"input_tokens":9223372036854775807,"output_tokens":9223372036854775807}}""" + "\n\n";
        reader.Observe(B(body), endOfStream: true);

        Assert.Equal(long.MaxValue, reader.InputTokens);
        Assert.Equal(long.MaxValue, reader.OutputTokens);
    }

    [Fact]
    public void JsonReader_StopsAtTheFirstClosedUsageObject_SecondReportIsNotCounted()
    {
        var reader = new OpenAiJsonUsageReader();
        reader.Observe(B("""{"usage":{"prompt_tokens":1},"usage":{"prompt_tokens":999999}}"""), endOfStream: true);

        Assert.Equal(1L, reader.InputTokens);
    }

    // The closing-brace constraint noted at ExtremeReport binds interpolation too: with
    // two '$' the raw part must not END on two consecutive '}', so each JSON tail keeps
    // its last brace (two for the Anthropic start frame) in the appended string instead.
    private static string ReportWith(string kind, long value) => kind switch
    {
        "openai-json" => $$"""{"usage":{"prompt_tokens":{{value}},"completion_tokens":{{value}}}""" + "}",
        "anthropic-json" => $$"""{"usage":{"input_tokens":{{value}},"output_tokens":{{value}}}""" + "}",
        "openai-sse" => $$"""data: {"id":"x","choices":[],"usage":{"prompt_tokens":{{value}},"completion_tokens":{{value}}}""" + "}\n\n",
        _ => $$"""data: {"type":"message_start","message":{"usage":{"input_tokens":{{value}}}""" + "}}\n\n"
            + $$"""data: {"type":"message_delta","usage":{"output_tokens":{{value}}}""" + "}\n\n",
    };

    // F-1 boundary, both sides, all four readers: the ceiling is inclusive — exactly at
    // MaxReportedTokensPerField is metered verbatim; one token above is refused per field
    // and counted.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    [InlineData("openai-sse")]
    [InlineData("anthropic-sse")]
    public void ReportExactlyAtTheCeiling_IsMeteredVerbatim(string kind)
    {
        var reader = NewReader(kind, 100L);
        reader.Observe(B(ReportWith(kind, 100)), endOfStream: true);

        Assert.Equal(100L, reader.InputTokens);
        Assert.Equal(100L, reader.OutputTokens);
        Assert.Equal(0, reader.RejectedReportedFields);
    }

    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    [InlineData("openai-sse")]
    [InlineData("anthropic-sse")]
    public void ReportOneAboveTheCeiling_IsRefusedAndCountedPerField(string kind)
    {
        var reader = NewReader(kind, 100L);
        reader.Observe(B(ReportWith(kind, 101)), endOfStream: true);

        Assert.Null(reader.InputTokens);
        Assert.Null(reader.OutputTokens);
        Assert.Equal(2, reader.RejectedReportedFields);
    }

    // SEC-F-3 evidence, closed by M56 F-3: one throwing reader still costs the response its
    // whole token count and the caller's bytes stay byte-identical (fail-open, unchanged) —
    // but the swallow is no longer silent: each catch increments
    // credprox.usage.read_failures with a fixed arm tag, and the peek records the failure so
    // the route's completion path warns once per route. The operator can now tell "the
    // provider reported nothing" from "metering broke on this response".
    [Fact]
    public async Task ReaderThatThrows_LosesTheWholeResponsesUsage_BytesUntouched()
    {
        var reader = new ThrowingThenGoodReader();
        var payload = B("""{"usage":{"prompt_tokens":7,"completion_tokens":9}}""");
        await using var peek = new UsagePeekStream(new MemoryStream(payload), reader, maxParseBytes: 1024);

        var forwarded = new MemoryStream();
        var failures = await CollectReadFailures(() => peek.CopyToAsync(forwarded));

        Assert.Equal(payload, forwarded.ToArray());
        Assert.Equal(1, reader.Observations);
        Assert.Null(reader.InputTokens);
        Assert.Null(reader.OutputTokens);
        Assert.True(peek.ReadFailed, "the feed swallow must record the failure on the peek (F-3)");
        Assert.Equal(new[] { (1L, "feed") }, failures);
    }

    // The second swallow arm: a reader that survives the body but throws at its final
    // observation (early DisposeAsync, before EOF, is the production shape — abort or client
    // disconnect). Bytes forwarded so far stay forwarded; the catch is counted on the
    // complete arm, not silently dropped.
    [Fact]
    public async Task ReaderThrowingAtCompletion_IsCountedOnTheCompleteArm_BytesSoFarUntouched()
    {
        var reader = new ThrowingOnCompleteReader();
        var payload = B("""{"usage":{"prompt_tokens":7,"completion_tokens":9}}""");
        var peek = new UsagePeekStream(new MemoryStream(payload), reader, maxParseBytes: 1024);

        var first = new byte[4];
        var failures = await CollectReadFailures(async () =>
        {
            _ = await peek.ReadAsync(first);
            await peek.DisposeAsync(); // not EOF yet: SafeComplete's final observation throws
        });

        Assert.Equal(payload[..4], first);
        Assert.True(peek.ReadFailed, "the completion swallow must record the failure on the peek (F-3)");
        Assert.Equal(new[] { (1L, "complete") }, failures);
    }

    // Records every credprox.usage.read_failures measurement emitted during feed() — the
    // F-3 sibling of CollectRejections, same one-instrument listener shape and the same
    // isolation. CredProxMeteringStreamTests' throwing-peek cells emit both arms of this
    // counter from a parallel class while these cells assert exact arrays; nothing on the
    // counter itself separates them (no attribution tag), so the UsageMetricsIsolation
    // collection is what keeps these counts clean.
    private static async Task<List<(long Value, string Arm)>> CollectReadFailures(Func<Task> feed)
    {
        List<(long, string)> seen = [];
        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (instrument.Name == "credprox.usage.read_failures")
                {
                    l.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>((instrument, value, tags, _) =>
        {
            var arm = "";
            foreach (var tag in tags)
            {
                if (tag.Key == "credprox.reason")
                {
                    arm = tag.Value?.ToString() ?? "";
                }
            }

            seen.Add((value, arm));
        });
        listener.Start();
        await feed();
        return seen;
    }

    private sealed class ThrowingOnCompleteReader : IUsageReader
    {
        public string Format => "sec-pass-complete-throwing";
        public bool CanRead(string? mediaType) => true;
        public long? InputTokens { get; private set; }
        public long? OutputTokens { get; private set; }

        public void Observe(ReadOnlySpan<byte> utf8Chunk, bool endOfStream)
        {
            if (endOfStream && utf8Chunk.IsEmpty)
            {
                throw new InvalidOperationException("hostile at completion");
            }

            InputTokens = 7;
            OutputTokens = 9;
        }
    }

    // The SEC-F-2 era cell JsonReader_ParseCostTracksChunkCount_NotBodyBytes asserted
    // ratio > 8 to pin the exposure; F-2 inverted it. The lead then ruled (2026-11-27)
    // that the WALL-time ratio is not CI-proof — it went red at x11.3 on a box loaded by
    // another rig's battery — so this cell now asserts the WORK: the walker's internal
    // scanned-byte count. Same 256 KiB body, same bytes, only the chunk size differs
    // (32x the Observe calls). A single-pass engine re-scans at most the parked token
    // around each boundary, so the count barely moves with chunk size; the pre-F-2 engine
    // re-walked the whole held prefix every pass and would measure x20-x32 HERE. The count
    // is deterministic — no load can breach the bound; wall-time numbers live in
    // docs/operations/metrics.md as measurements instead.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void JsonReader_ParseCostIsLinearInBytes_NotChunkCount(string kind)
    {
        static long ScannedBytes(IUsageReader reader) => reader switch
        {
            OpenAiJsonUsageReader openai => openai.BytesScanned,
            AnthropicJsonUsageReader anthropic => anthropic.BytesScanned,
            _ => throw new InvalidOperationException("cost cell wired to a non-JSON reader"),
        };

        var coarseReader = NewReader(kind);
        FeedDripped(coarseReader, 256 * 1024, 4096);
        var fineReader = NewReader(kind);
        FeedDripped(fineReader, 256 * 1024, 128);

        var coarse = ScannedBytes(coarseReader);
        var fine = ScannedBytes(fineReader);
        Assert.True(
            coarse >= 256L * 1024,
            $"the coarse feed only scanned {coarse} bytes of a 256 KiB body — the counter, not the engine, is broken");
        var ratio = fine / (double)coarse;

        // Bound 1.5 on a count, not a wall: 128-byte boundaries re-touch at most a
        // token's bytes each (tens of bytes per boundary here), so honest cost growth is
        // a few percent; the re-walk engine's x20-x32 is unreachably far away.
        Assert.True(
            ratio < 1.5,
            $"128-byte chunks scanned {fine} bytes against {coarse} for 4096-byte chunks (x{ratio:F2}); single-pass cost must not track chunk count (M56 F-2, lead load-proofing ruling).");
    }

    // M56 F-2 behavior-preservation pins (they pass on the old re-walk engine too, which
    // re-parses the whole prefix every pass): the chunk boundary may fall ANYWHERE,
    // including inside a token - the places where a naive resume breaks. Mid-number:
    // 1234 split after "123" must still meter 1234, not 123 plus garbage.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ChunkBoundaryMidNumber_MetersTheCompletedValue(string kind)
    {
        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":1234,"completion_tokens":9}}"""
            : """{"usage":{"input_tokens":1234,"output_tokens":9}}"""
            ;
        var cut = body.IndexOf('4'); // inside the input count: "...:123" | "4,..."
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Equal(1234L, reader.InputTokens);
        Assert.Equal(9L, reader.OutputTokens);
    }

    // Mid-escape: the chunk ENDS on the backslash of \n inside a string that comes before
    // usage. A skip that loses the pending-escape flag ends the string one byte early and
    // mis-parses everything after it; usage sits behind the string on purpose.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ChunkBoundaryAfterBackslash_KeepsTheEscapeCarried(string kind)
    {
        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"note":"a\nb","usage":{"prompt_tokens":5,"completion_tokens":7}}"""
            : """{"note":"a\nb","usage":{"input_tokens":5,"output_tokens":7}}"""
            ;
        var cut = body.IndexOf('\\') + 1; // split AFTER the backslash
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Equal(5L, reader.InputTokens);
        Assert.Equal(7L, reader.OutputTokens);
    }

    // F-2 carry-over grammar edges (each also the old re-walk engine's answer, which
    // re-parses the whole prefix): the scoped mutation run showed the open-token arms and
    // the number-byte grammar were the new code's surviving mutants, so every token
    // class the carry-over scans gets its own boundary. Mid-literal: a bool where a
    // count is expected is not a report (the switch only accepts Number), and the scan
    // must still close the literal so the field BEHIND it meters.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ChunkBoundaryMidLiteral_KeepsTheFollowingFieldMetered(string kind)
    {
        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":true,"completion_tokens":7}}"""
            : """{"usage":{"input_tokens":true,"output_tokens":7}}"""
            ;
        var cut = body.IndexOf("true", StringComparison.Ordinal) + 2; // inside the literal
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Null(reader.InputTokens); // a literal is not a count
        Assert.Equal(7L, reader.OutputTokens);
    }

    // A float where a count is expected stays decline-not-failure across a boundary in
    // the number grammar itself: 1.5e2 is syntactically a complete number, TryGetInt64
    // declines it, the parse window stays open, and the integer sibling still meters.
    // This boundary crosses the scanner's '.' and 'e' classifications.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ChunkBoundaryInsideFloatValue_DeclinesNotFails(string kind)
    {
        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":1.5e2,"completion_tokens":9}}"""
            : """{"usage":{"input_tokens":1.5e2,"output_tokens":9}}"""
            ;
        var cut = body.IndexOf(".5", StringComparison.Ordinal) + 1; // right after the '.'
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Null(reader.InputTokens);
        Assert.Equal(9L, reader.OutputTokens);
    }

    // A negative count is not a report (monotonic-counter guard), and the minus sign is
    // exactly the byte that arms the number carry-over — a scanner that started one byte
    // late would read "5" and meter a negative input count.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ChunkBoundaryAfterMinusSign_KeepsTheNegativeDeclined(string kind)
    {
        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":-5,"completion_tokens":6}}"""
            : """{"usage":{"input_tokens":-5,"output_tokens":6}}"""
            ;
        var cut = body.IndexOf('-', StringComparison.Ordinal) + 1; // after the '-', inside the number
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Null(reader.InputTokens);
        Assert.Equal(6L, reader.OutputTokens);
    }

    // Two more carry-over grammar edges from per-survivor classification of the walker
    // mutation run (that run predates this whole cell family, so no existing boundary
    // crossed these bytes). Mid-number ZERO/NINE: 0 and 9 are the edges of the digit
    // range in IsNumberByte — if either edge slips (0 excluded, 9 excluded) the number
    // is cut early at that digit behind the boundary and neither its value nor the
    // sibling behind it survives correctly.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ChunkBoundaryMidNumberZeroNine_MetersTheCompletedValue(string kind)
    {
        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":1209,"completion_tokens":6}}"""
            : """{"usage":{"input_tokens":1209,"output_tokens":6}}"""
            ;
        var cut = body.IndexOf("1209", StringComparison.Ordinal) + 2; // "…:12" | "09,…"
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Equal(1209L, reader.InputTokens);
        Assert.Equal(6L, reader.OutputTokens);
    }

    // Upper-case E and the exponent sign must be CARRIED across the boundary, not
    // treated as terminators: 1E-5 / 1E+5 are one syntactically complete number each
    // (openai carries the minus alternative, anthropic the plus alternative). Dropping
    // the E or sign alternative cuts the number at that byte, the reader then resumes
    // inside the token, the parse goes malformed and the sibling field stops metering;
    // the float itself stays decline-not-failure either way.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ChunkBoundaryAfterUpperE_CarriesExponentAndDeclines(string kind)
    {
        var reader = NewReader(kind);
        var exponent = kind == "openai-json" ? "1E-5" : "1E+5";
        var body = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":1E-5,"completion_tokens":9}}"""
            : """{"usage":{"input_tokens":1E+5,"output_tokens":9}}"""
            ;
        var cut = body.IndexOf(exponent, StringComparison.Ordinal) + 1; // "…:1" | "E±5,…"
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Null(reader.InputTokens); // 1E-5 / 1E+5 are not Int64 counts
        Assert.Equal(9L, reader.OutputTokens);
    }

    // The empty string splits between its own two quotes: the string carry-over starts
    // one byte past the opening quote, so a one-byte slip in that start either loses the
    // closing quote or re-reads the opening one; usage sits behind it on purpose.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ChunkBoundaryInsideEmptyString_MetersTheFollowingUsage(string kind)
    {
        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"a":"","usage":{"prompt_tokens":5,"completion_tokens":7}}"""
            : """{"a":"","usage":{"input_tokens":5,"output_tokens":7}}"""
            ;
        var cut = body.IndexOf("\"\"", StringComparison.Ordinal) + 1; // between the two quotes
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Equal(5L, reader.InputTokens);
        Assert.Equal(7L, reader.OutputTokens);
    }

    // The walker meters a count ONLY when it sits at depth 2 directly inside the "usage"
    // object (_inUsage && CurrentDepth == 2). A hostile vendor can plant the metered NAMES
    // at the wrong depth — nested one level deeper inside usage, or repeated at the top
    // level beside usage — and a walker gate that leaks either position would bill bytes
    // the response never reported in its usage object. Only the depth-2 name may meter;
    // the sibling at the right depth proves the body parses (lead unit, 2026-11-27).
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void MeteredNameAtWrongDepth_IsNotMetered(string kind)
    {
        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"usage":{"detail":{"prompt_tokens":7},"completion_tokens":9},"prompt_tokens":3}"""
            : """{"usage":{"meta":{"input_tokens":7},"output_tokens":9},"input_tokens":3}"""
            ;
        reader.Observe(B(body), endOfStream: true);

        Assert.Null(reader.InputTokens);   // depth-3 inside usage AND top-level beside it
        Assert.Equal(9L, reader.OutputTokens); // the lone depth-2 name inside "usage"
    }

    // The parse window is a BYTE BUDGET on what the peek may hand the reader
    // (MaxUsageParseBytes): the cap edge falling inside a token truncates the feed there,
    // the parked token never completes, and usage behind the window stays unmetered —
    // while the CALLER still receives every byte, framing intact. The walker's scanned
    // count must equal exactly the window: every fed byte counted once across the carry,
    // no re-scan of the held prefix (the M56 F-2 accounting, pinned against the cap).
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void ParseWindowCap_CutsMidToken_UnmeteredAndExactlyTheWindowScanned(string kind)
    {
        static long ScannedBytes(IUsageReader reader) => reader switch
        {
            OpenAiJsonUsageReader openai => openai.BytesScanned,
            AnthropicJsonUsageReader anthropic => anthropic.BytesScanned,
            _ => throw new InvalidOperationException("cap cell wired to a non-JSON reader"),
        };

        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":123456,"completion_tokens":9}}"""
            : """{"usage":{"input_tokens":123456,"output_tokens":9}}"""
            ;
        var cap = body.IndexOf("123456", StringComparison.Ordinal) + 2; // "...:12" | "3456,..."
        using (var peek = new UsagePeekStream(new MemoryStream(B(body)), reader, cap))
        using (var forwarded = new MemoryStream())
        {
            peek.CopyTo(forwarded);
            Assert.Equal(body.Length, forwarded.Length); // forwarding never depends on the window
        }

        Assert.Null(reader.InputTokens);  // truncated inside the token: it never completes
        Assert.Null(reader.OutputTokens); // usage behind the window is never parsed
        Assert.Equal(cap, ScannedBytes(reader)); // exactly the window, every byte once
    }

    // A completed document with MORE bytes behind it is terminal: the walk never
    // continues past the document, whatever the trailing bytes claim. The first usage
    // object wins — here the trailing bytes are a whole second document reporting
    // larger counts, which must not appear (lead unit, 2026-11-27; the terminal shape
    // the old engine reached by re-throwing forever). This pins FIRST-USAGE-WINS, not
    // a release at close: behind the closed-usage gate the walk meters nothing on any
    // follow-up observation whether or not the held prefix was dropped, so the close
    // path's Release() removal mutants are memory-only equivalence, never metering
    // behavior (lead ruling, 2026-11-27).
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void BytesBehindCompletedUsageDocument_NeverMeter(string kind)
    {
        var reader = NewReader(kind);
        var first = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":5,"completion_tokens":9}}"""
            : """{"usage":{"input_tokens":5,"output_tokens":9}}"""
            ;
        var tail = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":99,"completion_tokens":99}}"""
            : """{"usage":{"input_tokens":99,"output_tokens":99}}"""
            ;
        reader.Observe(B(first + tail), endOfStream: true);

        Assert.Equal(5L, reader.InputTokens);
        Assert.Equal(9L, reader.OutputTokens);
    }

    // Three walker families whose single-term mutants move real metered values but that no
    // cell exercised (1,801-row reviewer corpus through both JSON readers). GREEN-first by
    // ruling: every case passes
    // on the current code and kills its named single-term mutant.

    // The root-document arms at :234/:239/:241 fire only on the ROOT document's closing
    // token (CurrentDepth == 0). A value that merely ends mid-document — an array, true or
    // null sitting before the usage field — must not read as document end. On the widened
    // (!= 0) mutant the false match sets documentDone, the pass had consumed to _length so
    // :275 takes the exact-edge RESET, the next chunk starts mid-document, the JsonException
    // at :253 sets _malformedTail, and the usage behind it is lost (reviewer witness: clean
    // IN=5 OUT=9, EndArray/True/Null mutants meter nothing; the arms are untested otherwise).
    [Theory]
    [InlineData("openai-json", "array")]
    [InlineData("openai-json", "true")]
    [InlineData("openai-json", "null")]
    [InlineData("anthropic-json", "array")]
    [InlineData("anthropic-json", "true")]
    [InlineData("anthropic-json", "null")]
    public void ValueClosingMidDocument_IsNotDocumentEnd_FollowingUsageMeters(string kind, string valueShape)
    {
        var reader = NewReader(kind);
        var value = valueShape switch
        {
            "array" => "[1]",
            "true" => "true",
            _ => "null",
        };
        var usage = kind == "openai-json"
            ? """{"prompt_tokens":5,"completion_tokens":9}"""
            : """{"input_tokens":5,"output_tokens":9}"""
            ;
        var body = $$"""{"a":{{value}},"usage":{{usage}}}""";
        var cut = body.IndexOf(','); // right behind the mid-document value
        reader.Observe(B(body[..cut]), endOfStream: false);
        reader.Observe(B(body[cut..]), endOfStream: true);

        Assert.Equal(5L, reader.InputTokens);
        Assert.Equal(9L, reader.OutputTokens);
    }

    // A root document ending exactly at the chunk edge with the stream still open is the
    // :275 exact-edge case: the reset there lets the NEXT document parse from clean state.
    // Reviewer witness: clean IN=8 OUT=7 across the two chunks; the :275 mutants (== widened
    // and the arithmetic form) take the bytes-behind branch at :288 instead, set
    // _malformedTail, and meter nothing. The scalar variant runs the same reset off a root
    // True (:239) instead of a root object.
    [Theory]
    [InlineData("openai-json", "object")]
    [InlineData("openai-json", "scalar")]
    [InlineData("anthropic-json", "object")]
    [InlineData("anthropic-json", "scalar")]
    public void FirstDocumentEndsAtExactChunkEdge_FollowingUsageDocumentMeters(string kind, string docShape)
    {
        var reader = NewReader(kind);
        var first = docShape == "object" ? """{"a":1}""" : "true";
        var second = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":8,"completion_tokens":7}}"""
            : """{"usage":{"input_tokens":8,"output_tokens":7}}"""
            ;
        reader.Observe(B(first), endOfStream: false);
        reader.Observe(B(second), endOfStream: true);

        Assert.Equal(8L, reader.InputTokens);
        Assert.Equal(7L, reader.OutputTokens);
    }

    // :141/:155 carry accounting, pinned exactly (the family is counter-only: the reviewer's
    // corpus showed the scanned counter move on 759/825/1,636 rows with no metered value,
    // so only an exact BytesScanned assertion on a multi-chunk carry body reaches it —
    // :155 needs _resumePos > 0, :141 needs a carry that CLOSES across a boundary). Two
    // mid-number cuts park "123456" and then close it: every stream byte counts once, plus
    // the parked token's already-consumed bytes are re-read on each RESUME pass — its 2
    // bytes at :129 on pass two, its 4 bytes at :155 on pass three, so the honest exact
    // total is body.Length + 2 + 4 = body.Length + 6. Bounded re-touch per boundary, never
    // a whole-prefix re-walk (F-2). The clean :141 term is zero (_openPos stays at the
    // parked token start); an arithmetic mutant makes it nonzero and dies on this exact.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void MultiChunkCarry_BytesScannedCountsEveryByteAndEachTokenRetakeExactly(string kind)
    {
        static long ScannedBytes(IUsageReader reader) => reader switch
        {
            OpenAiJsonUsageReader openai => openai.BytesScanned,
            AnthropicJsonUsageReader anthropic => anthropic.BytesScanned,
            _ => throw new InvalidOperationException("accounting cell wired to a non-JSON reader"),
        };

        var reader = NewReader(kind);
        var body = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":123456,"completion_tokens":9}}"""
            : """{"usage":{"input_tokens":123456,"output_tokens":9}}"""
            ;
        var s = body.IndexOf("123456", StringComparison.Ordinal);
        reader.Observe(B(body[..(s + 2)]), endOfStream: false); // parks the number at "12"
        reader.Observe(B(body[(s + 2)..(s + 4)]), endOfStream: false); // carry still open at "34"
        reader.Observe(B(body[(s + 4)..]), endOfStream: true); // "56" closes the carry

        Assert.Equal(123456L, reader.InputTokens);
        Assert.Equal(9L, reader.OutputTokens);
        Assert.Equal(body.Length + 6, ScannedBytes(reader)); // every byte once + 2 + 4 parked-token re-reads
    }

    /// <summary>
    /// Feeds a body of <paramref name="totalBytes"/> in <paramref name="chunkSize"/> chunks.
    /// The body is one unterminated string value — the shape that re-scans an open token
    /// under a naive resume and costs a full re-walk under the pre-F-2 final-pass-per-chunk
    /// engine; the single-pass readers must carry the open string instead. Returns the wall
    /// time of the feed.
    /// </summary>
    private static TimeSpan FeedDripped(IUsageReader reader, int totalBytes, int chunkSize)
    {
        var body = new byte[totalBytes];
        var prefix = Encoding.ASCII.GetBytes("{\"a\":\"");
        Array.Copy(prefix, body, prefix.Length);
        for (var i = prefix.Length; i < totalBytes; i++)
        {
            body[i] = (byte)'A';
        }

        var started = Stopwatch.GetTimestamp();
        for (var offset = 0; offset < totalBytes; offset += chunkSize)
        {
            var length = Math.Min(chunkSize, totalBytes - offset);
            reader.Observe(body.AsSpan(offset, length), endOfStream: offset + length == totalBytes);
        }

        return Stopwatch.GetElapsedTime(started);
    }

    // 3b review finding F-A (LOW, tests-only): the malformed-terminal survivors :104/:106/:259
    // are a coverage gap, not equivalence — a usage document behind a MALFORMED chunk must stay
    // unmetered forever. The :246-:249 close gate already masks the usage-closed half of the
    // :104 guard (pinned by BytesBehindCompletedUsageDocument), so the unpoliced half is the
    // malformed one: a first chunk whose parse throws marks the tail malformed and releases the
    // bytes; a later Observe carrying a usage document must then meter nothing at all.
    // GREEN-first: green at the clean tip (the fail-closed stance is shipped behavior today);
    // the three hand-measured mutants — :104 ||-to-&&, :106 return-removal, :259
    // _malformedTail=false — each open the gate and turn this cell RED.
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void UsageBehindMalformedChunk_NeverMeters(string kind)
    {
        var reader = NewReader(kind);
        var usage = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":5,"completion_tokens":9}}"""
            : """{"usage":{"input_tokens":5,"output_tokens":9}}"""
            ;
        reader.Observe(B("""{"a":1}x"""), endOfStream: false);
        reader.Observe(B(usage), endOfStream: true);
        Assert.Null(reader.InputTokens);
        Assert.Null(reader.OutputTokens);
    }

    // 3b review finding F-A2 (INFO), resolved as UNREACHED-WITH-EVIDENCE, not a kill:
    // the :290-:292 trailing-bytes arm stayed NoCoverage, and four shapes now prove it is
    // not reached through Observe — {"a":1}x and {"a":1}{ as FINAL blocks throw into the
    // :259 catch first; this NON-final shape (completed document + open string behind it)
    // measured GREEN under a :290 _malformedTail=false mutant AND stayed GREEN with the
    // whole arm body replaced by a named throw — the arm never executed; the observable
    // terminal for this shape is a different arm. Claim is exactly: unreached by every
    // shape tested through Observe — not "the arm is dead" (reviewer's caution kept).
    // The cell is kept as a behavior REGRESSION PIN: bytes sitting behind a completed
    // root document end the attempt and nothing behind them ever meters, whichever arm
    // decides it (same standing as the compound-behavior pins the verdict keeps).
    // Witness logs: mutant + probe series, s4-u0-mutants-20261127.log (builder tree).
    [Theory]
    [InlineData("openai-json")]
    [InlineData("anthropic-json")]
    public void BytesBehindCompletedDocumentNonFinal_TerminatesUnmetered(string kind)
    {
        var reader = NewReader(kind);
        var usage = kind == "openai-json"
            ? """{"usage":{"prompt_tokens":5,"completion_tokens":9}}"""
            : """{"usage":{"input_tokens":5,"output_tokens":9}}"""
            ;
        reader.Observe(B("""{"a":1}"abc"""), endOfStream: false);
        reader.Observe(B(usage), endOfStream: true);
        Assert.Null(reader.InputTokens);
        Assert.Null(reader.OutputTokens);
    }

    /// <summary>A reader that throws on its first chunk and would report usage on the next.</summary>
    private sealed class ThrowingThenGoodReader : IUsageReader
    {
        public int Observations { get; private set; }

        public string Format => "sec-pass-throwing";

        public bool CanRead(string? mediaType) => true;

        public long? InputTokens { get; private set; }

        public long? OutputTokens { get; private set; }

        public void Observe(ReadOnlySpan<byte> utf8Chunk, bool endOfStream)
        {
            Observations++;
            if (Observations == 1)
            {
                throw new InvalidOperationException("hostile reader");
            }

            InputTokens = 7;
            OutputTokens = 9;
        }
    }
}

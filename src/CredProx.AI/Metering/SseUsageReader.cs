using System.Text.Json;

namespace CredProx;

/// <summary>
/// The SSE framing the streaming usage readers share: frames the event stream into
/// events as their bytes arrive, parses each <c>data</c> payload as JSON and takes token
/// counts from the usage object the derived reader trusts. Framing never withholds caller
/// bytes: the peek forwards every byte and this reader only observes copies. An event
/// larger than <see cref="MaxEventBytes"/> (the framing cap
/// <see cref="EventScrubbingStream"/> uses for the same reason) is skipped, and skipped
/// cleanly, so the events after it are still metered; the cross-chunk edge of a skipped
/// event's terminator is held for exactly that. Events whose <c>data</c> payload is not
/// valid JSON, or holds no trusted usage, are unmetered.
/// </summary>
internal abstract class SseUsageReader(CredProxMeteringOptions? options) : IUsageReader
{
    internal const int MaxEventBytes = 64 * 1024;

    // The frame is materialised on the first chunk that really carries bytes, not at
    // construction: the usage opt-in resolves every registered reader per response to
    // probe selection, and a JSON answer on a busy AI route must not pay for this buffer.
    private byte[]? _frameBuffer;
    private byte[] Frame => _frameBuffer ??= new byte[MaxEventBytes];
    private int _length;
    private int _scanStart;
    private int _frameStart; // window head; consumed bytes stay as dead headroom until an append reclaims them

    /// <summary>
    /// Bytes the frame buffer has physically moved. Tests use it to bound the copy work a
    /// burst of small vendor events causes, as <c>UsageJsonWalker.BytesScanned</c> does
    /// for the JSON path.
    /// </summary>
    internal long FrameCopyBytes { get; private set; }

    // While an oversized event is being skipped, the last three bytes are kept: an event
    // terminator (longest spelling \r\n\r\n is four bytes, so three held plus one new is
    // enough to recognise one split across any chunk edge).
    private readonly byte[] _tail = new byte[3];
    private int _tailLength;
    private bool _skipEvent;

    // A single reported field above this ceiling is refused, never clamped. The
    // default-options fallback exists only for direct constructions (tests, fuzz): the
    // metering path resolves the readers through DI, which passes the live options
    // singleton. The fallback must not allocate per instance, because readers are
    // constructed per response to probe selection, hence the shared static.
    private static readonly CredProxMeteringOptions DefaultOptions = new();
    private readonly long _maxTokensPerField =
        options?.MaxReportedTokensPerField ?? DefaultOptions.MaxReportedTokensPerField;

    public long? InputTokens { get; private set; }

    public long? OutputTokens { get; private set; }

    public int RejectedReportedFields { get; private set; }

    public abstract string Format { get; }

    /// <summary>The usage object's input-token property for this provider.</summary>
    protected abstract string InputTokensProperty { get; }

    /// <summary>The usage object's output-token property for this provider.</summary>
    protected abstract string OutputTokensProperty { get; }

    /// <summary>
    /// Finds the usage object in an event's JSON root, only where the provider documents
    /// it. A <c>usage</c> anywhere else is not the provider's report and is ignored.
    /// </summary>
    protected abstract bool TryGetTrustedUsage(JsonElement root, out JsonElement usage);

    /// <summary>
    /// Whether the usage object found in this event may report output tokens. A provider
    /// whose stream opens with a placeholder output count overrides this so the
    /// placeholder never stands in for the final count when the stream ends early.
    /// </summary>
    protected virtual bool ReportsOutputTokens(JsonElement root) => true;

    public bool CanRead(string? mediaType) =>
        mediaType is not null && mediaType.Equals("text/event-stream", StringComparison.OrdinalIgnoreCase);

    private void ReportRejection()
    {
        RejectedReportedFields++;
        if (CredProxAiDiagnostics.RejectedReports.Enabled)
        {
            CredProxAiDiagnostics.RejectedReports.Add(
                1,
                new KeyValuePair<string, object?>(AiMeteringTags.RejectedReasonTag, AiMeteringTags.AboveCeilingReason));
        }
    }

    public void Observe(ReadOnlySpan<byte> utf8Chunk, bool endOfStream)
    {
        var position = 0;
        while (position < utf8Chunk.Length)
        {
            var rest = utf8Chunk[position..];
            if (_skipEvent)
            {
                var tailLength = _tailLength;
                if (!TryFindBoundary(_tail.AsSpan(0, tailLength), rest, out var boundaryStart, out var boundaryLength))
                {
                    // The skipped event keeps running past this chunk; the last three
                    // bytes of held-tail ++ chunk are kept so its terminator is still
                    // recognised when it splits across chunks. Stack copy first: the held
                    // tail aliases the destination.
                    Span<byte> before = stackalloc byte[3];
                    _tail.AsSpan(0, tailLength).CopyTo(before);
                    KeepTailConcat(before[..tailLength], rest);
                    return;
                }

                // Bytes of the chunk before the terminator belong to the skipped event;
                // what follows it starts the next event, which this reader reads normally.
                _skipEvent = false;
                _tailLength = 0;
                _length = 0;
                _scanStart = 0;
                _frameStart = 0;
                position += Math.Max(boundaryStart + boundaryLength - tailLength, 0);
                continue;
            }

            var take = Math.Min(MaxEventBytes - _length, rest.Length);
            if (MaxEventBytes - (_frameStart + _length) < take)
            {
                // The cursor left dead headroom blocking this append: reclaim it. This is
                // the frame's only physical move, and at most one per delivered chunk, so
                // a burst of tiny events stays linear work on the response copy path.
                Frame.AsSpan(_frameStart, _length).CopyTo(Frame);
                FrameCopyBytes += _length;
                _frameStart = 0;
            }

            rest[..take].CopyTo(Frame.AsSpan(_frameStart + _length));
            _length += take;
            position += take;
            DrainFrame();
        }

        if (endOfStream && !_skipEvent && _length > 0)
        {
            // A trailing incomplete event: parse attempt anyway. A provider that ends the
            // stream after a final event without its blank line still gets that event read.
            ObserveEvent(Frame.AsSpan(_frameStart, _length));
            _length = 0;
            _frameStart = 0;
        }
    }

    /// <summary>
    /// Consumes whole events from the frame, scanning from the last resume point (the
    /// pattern is at most four bytes, so a boundary split across chunks resumes at
    /// <c>length-3</c>). Returns whether any event was consumed.
    /// </summary>
    private bool DrainFrame()
    {
        var consumedAny = false;
        while (true)
        {
            // Scan only the valid window: bytes past the window are stale frame memory
            // (the cursor leaves its predecessor behind) and must never read as a
            // boundary.
            var index = IndexOfBoundary(Frame.AsSpan(_frameStart + _scanStart, _length - _scanStart));
            if (index < 0)
            {
                _scanStart = Math.Max(0, _length - 3);
                break;
            }

            index += _scanStart;
            var frame = Frame;
            var boundaryLength = BoundaryLength(frame.AsSpan(_frameStart + index), _length - index);
            ObserveEvent(frame.AsSpan(_frameStart, index));
            _frameStart += index + boundaryLength;
            _length -= index + boundaryLength;
            _scanStart = 0;
            consumedAny = true;
        }

        if (_length == MaxEventBytes)
        {
            // The event outgrew the cap: skip it. The last bytes are kept so the
            // terminator is still recognised while skipping.
            _skipEvent = true;
            _tailLength = 0;
            KeepTail(Frame.AsSpan(_frameStart + _length - 3, 3));
            _length = 0;
            _scanStart = 0;
            _frameStart = 0;
        }

        return consumedAny;
    }

    private void KeepTail(ReadOnlySpan<byte> data) => KeepTailConcat([], data);

    /// <summary>
    /// Holds the last (at most) three bytes of the logical concatenation of
    /// <paramref name="held"/> and <paramref name="fresh"/>: the cross-chunk memory of a
    /// skipped event. Callers pass a stack copy when <paramref name="held"/> aliases
    /// <see cref="_tail"/>.
    /// </summary>
    private void KeepTailConcat(ReadOnlySpan<byte> held, ReadOnlySpan<byte> fresh)
    {
        var total = held.Length + fresh.Length;
        var take = Math.Min(3, total);
        for (var i = 0; i < take; i++)
        {
            var at = total - take + i;
            _tail[i] = at < held.Length ? held[at] : fresh[at - held.Length];
        }

        _tailLength = take;
    }

    /// <summary>
    /// Finds the first event terminator in the concatenation of <paramref name="tail"/>
    /// and <paramref name="rest"/>, without materialising the concatenation.
    /// <paramref name="boundaryStart"/> is its offset in that concatenation and
    /// <paramref name="boundaryLength"/> its length.
    /// </summary>
    private static bool TryFindBoundary(
        ReadOnlySpan<byte> tail,
        ReadOnlySpan<byte> rest,
        out int boundaryStart,
        out int boundaryLength)
    {
        var total = tail.Length + rest.Length;
        for (var i = 0; i + 1 < total; i++)
        {
            var length = BoundaryLengthAt(i, tail, rest, total);
            if (length > 0)
            {
                boundaryStart = i;
                boundaryLength = length;
                return true;
            }
        }

        boundaryStart = 0;
        boundaryLength = 0;
        return false;
    }

    private static byte ByteAt(int i, ReadOnlySpan<byte> tail, ReadOnlySpan<byte> rest) =>
        i < tail.Length ? tail[i] : rest[i - tail.Length];

    private static int BoundaryLengthAt(int i, ReadOnlySpan<byte> tail, ReadOnlySpan<byte> rest, int total)
    {
        // Line terminators: \n, \r\n, \r. An event boundary is two consecutive terminators.
        // (No local named b, nor any identifier one byte before a quote: `x'…'` would lex
        // as identifier + char, not byte literal.)
        var first = ByteAt(i, tail, rest);
        var second = ByteAt(i + 1, tail, rest);
        if (first == (byte)'\n')
        {
            if (second == (byte)'\n')
            {
                return 2;
            }

            if (second == (byte)'\r' && i + 2 < total && ByteAt(i + 2, tail, rest) == (byte)'\n')
            {
                return 3;
            }
        }
        else if (first == (byte)'\r')
        {
            if (second == (byte)'\r')
            {
                return 2;
            }

            if (second == (byte)'\n' && i + 2 < total)
            {
                if (ByteAt(i + 2, tail, rest) == (byte)'\n')
                {
                    return 3; // \r\n then \n
                }

                if (ByteAt(i + 2, tail, rest) == (byte)'\r' && i + 3 < total && ByteAt(i + 3, tail, rest) == (byte)'\n')
                {
                    return 4; // \r\n then \r\n
                }
            }
        }

        return 0;
    }

    private static int IndexOfBoundary(ReadOnlySpan<byte> data)
    {
        for (var i = 0; i + 1 < data.Length; i++)
        {
            if (BoundaryLengthAt(i, [], data, data.Length) > 0)
            {
                return i;
            }
        }

        return -1;
    }

    private static int BoundaryLength(ReadOnlySpan<byte> at, int available) =>
        BoundaryLengthAt(0, [], at, Math.Min(available, at.Length));

    private void ObserveEvent(ReadOnlySpan<byte> eventBytes)
    {
        var position = 0;
        while (position < eventBytes.Length)
        {
            // One scan to the next line end: LF or a lone CR; a CR followed by LF
            // consumes both. Re-scanning the suffix for every line was quadratic
            // per event; a single forward scan is linear.
            var lineEnd = -1;
            for (var i = position; i < eventBytes.Length; i++)
            {
                var b = eventBytes[i];
                if (b is (byte)'\n' or (byte)'\r')
                {
                    lineEnd = i;
                    break;
                }
            }
            var line = lineEnd < 0 ? eventBytes[position..] : eventBytes[position..lineEnd];
            var skip = lineEnd >= 0 && eventBytes[lineEnd] == (byte)'\r'
                && lineEnd + 1 < eventBytes.Length && eventBytes[lineEnd + 1] == (byte)'\n' ? 2 : 1;
            position = lineEnd < 0 ? eventBytes.Length : lineEnd + skip;
            if (line.Length == 0 || line[0] == (byte)'#')
            {
                continue; // empty line, or a comment line such as a keep-alive
            }

            if (line[^1] == (byte)'\r')
            {
                line = line[..^1];
            }

            var colon = line.IndexOf((byte)':');
            if (colon < 0 || !line[..colon].SequenceEqual("data"u8))
            {
                continue;
            }

            var payload = line[(colon + 1)..];
            if (payload.Length > 0 && payload[0] == (byte)' ')
            {
                payload = payload[1..];
            }

            if (payload.Length > 0)
            {
                TryReadUsage(payload);
            }
        }
    }

    private void TryReadUsage(ReadOnlySpan<byte> payload)
    {
        JsonDocument document;
        try
        {
            // byte[] binding: this surface's Parse takes sequences, not spans. The event is
            // copied once here; bounded by the per-event cap. A non-JSON payload such as
            // OpenAI's `[DONE]` lands here too.
            document = JsonDocument.Parse(payload.ToArray());
        }
        catch (JsonException)
        {
            return; // not JSON (or malformed): unmetered, forward-only
        }

        using (document)
        {
            if (TryGetTrustedUsage(document.RootElement, out var usage)
                && usage.ValueKind == JsonValueKind.Object)
            {
                ApplyUsage(usage, ReportsOutputTokens(document.RootElement));
            }
        }
    }

    private void ApplyUsage(JsonElement usage, bool reportsOutput)
    {
        // A non-positive count is not a report: the field stays as it was (null when never
        // reported), the stance the counter descriptions advertise. A hostile or buggy
        // vendor body must never drive a monotonic counter down. Values are cumulative, so
        // the last positive value seen stands. A count above
        // CredProx:Metering:MaxReportedTokensPerField is refused too: counted in
        // credprox.usage.rejected_reports, never clamped into the field.
        // A value that is not a JSON number is not a report either. JsonElement.TryGetInt64
        // throws InvalidOperationException when ValueKind is not Number, does not parse a
        // JSON string value, and returns false on range overflow or on a lossy value such
        // as a fractional number. So the kind is checked first and nothing escapes
        // ApplyUsage, the same decline-is-not-failure stance the single-pass JSON walker
        // keeps, where only Number tokens are ever metered.
        if (usage.TryGetProperty(InputTokensProperty, out var input)
            && input.ValueKind == JsonValueKind.Number
            && input.TryGetInt64(out var inputTokens)
            && inputTokens > 0)
        {
            if (inputTokens > _maxTokensPerField)
            {
                ReportRejection();
            }
            else
            {
                InputTokens = inputTokens;
            }
        }

        if (reportsOutput
            && usage.TryGetProperty(OutputTokensProperty, out var output)
            && output.ValueKind == JsonValueKind.Number
            && output.TryGetInt64(out var outputTokens)
            && outputTokens > 0)
        {
            if (outputTokens > _maxTokensPerField)
            {
                ReportRejection();
            }
            else
            {
                OutputTokens = outputTokens;
            }
        }
    }
}

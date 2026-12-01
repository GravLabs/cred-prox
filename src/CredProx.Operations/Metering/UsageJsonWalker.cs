using System.Text.Json;

namespace CredProx;

/// <summary>
/// Single-pass engine behind the two non-streaming usage readers (M56 F-2, closing the
/// SEC-F-2 re-walk): every response byte is scanned a bounded number of times no matter
/// where the upstream cuts the stream, so cost is linear in bytes, not in chunk count.
/// The token semantics did NOT move: the walk below is the pre-F-2 switch, verbatim, and
/// <see cref="Utf8JsonReader"/> stays the single oracle for every token (its
/// accept / decline / malformed mapping is what the security pass measured). The
/// incremental part only decides where an OPEN token (string, number, literal) ends,
/// carrying a pending escape across chunk boundaries so a boundary inside a token is
/// just bytes, never a parse event.
/// The instance layout is allocation-aware (0.16.0): one of these is constructed per
/// response on every JSON route, so the walk's switch state lives in one flags byte,
/// the token counters are plain longs with reported-bits, and the empty buffer is a
/// shared static. No semantics below change.
/// </summary>
/// <remarks>
/// Why not plain CurrentState resume:
/// a parked reader rewinds BytesConsumed to the token start, JsonReaderState carries no
/// public start offset, so resume alone would re-scan the open token on every chunk —
/// exactly the drip attack this finding is about — and the open-token prefix cannot be
/// compacted. The carry-over below is what makes the resume cheap: while a token is open
/// it consumes NEW bytes only (O(1) per byte), and the completed token is handed back to
/// the reader exactly once. It never interprets token content, so "the string says what"
/// stays entirely the reader's business.
/// The pre-F-2 engine walked every chunk as the FINAL block, so an incomplete tail threw,
/// the catch kept every byte, and the next pass re-walked the whole prefix — the measured
/// x32. A complete document at a chunk edge resets the attempt (fresh document next, as
/// before); bytes sitting behind a completed document end the attempt, which is the same
/// terminal the old engine reached by throwing there on every pass; a stream that ends
/// inside a token or malformed past its last complete token ends the attempt unmetered.
/// </remarks>
internal class UsageJsonWalker(byte[] inputName, byte[] outputName, CredProxMeteringOptions? options)
{
    private static ReadOnlySpan<byte> UsageName => "usage"u8;

    // Ceiling ownership moved here with the walk (M56 F-1 semantics unchanged): the
    // shared default serves direct constructions; DI passes the live singleton.
    private static readonly CredProxMeteringOptions DefaultOptions = new();
    private readonly long _maxTokensPerField =
        options?.MaxReportedTokensPerField ?? DefaultOptions.MaxReportedTokensPerField;

    // The empty buffer is a shared static: an inline empty array is not Array.Empty
    // in this language version — it allocates a fresh zero-length array at every use,
    // and both uses (construction and every Release) run on the per-response path.
    private static readonly byte[] NoBytes = Array.Empty<byte>();

    // The walk's own state (this set predates F-2 — it was the readers' switch state,
    // carried across passes unchanged — packed into one flags byte so the per-object
    // cost, which is paid per response on every JSON route, stops being six fields.
    // UsageClosed and MalformedTail are sticky across Release exactly as the bools
    // were; a count only reports once its Reported* bit is set.
    private const byte InUsage = 1;
    private const byte AwaitingInput = 2;
    private const byte AwaitingOutput = 4;
    private const byte UsageClosed = 8;
    private const byte MalformedTail = 16;
    private const byte OpenEscape = 32;
    private const byte ReportedInput = 64;
    private const byte ReportedOutput = 128;

    private byte[] _buffer = NoBytes;
    private JsonReaderState _state;

    // Internal work counter (no public surface): every byte this engine touched —
    // each reader construction's span plus each carry-over loop's bytes. On the
    // single-pass engine this stays body-size plus token-sized re-lookback; the
    // pre-F-2 re-walk engine added the WHOLE held prefix to this number on every
    // chunk, so the chunk-size cost cell can assert linearity on this deterministic
    // count instead of on wall-clock time (which flakes CI under load).
    private long _bytesScanned;
    private long _inputTokens;
    private long _outputTokens;

    // F-2 carry-over: the parked reader's resume state (default until a park fills it)
    // and the absolute buffer position its resume span MUST start at — the parked
    // token's own start (witnessed: resuming with the buffer from byte 0 throws on
    // the final block; the same state over the suffix from the token start consumes
    // everything). No compaction while parked: the parked state's internal offsets
    // are tied to this buffer.
    private int _length;
    private int _resumePos;
    private int _openPos;
    private int _rejectedReportedFields;
    private byte _flags;

    private enum OpenToken : byte
    {
        None,
        String,
        Number,
        Literal,
    }

    private OpenToken _open;

    public long? InputTokens => (_flags & ReportedInput) != 0 ? _inputTokens : null;

    public long? OutputTokens => (_flags & ReportedOutput) != 0 ? _outputTokens : null;

    public int RejectedReportedFields => _rejectedReportedFields;

    /// <summary>
    /// Bytes scanned by this walker instance since creation (reader spans plus
    /// carry-over bytes), cumulative across documents. The cost cell asserts
    /// chunk-size independence on this count: it is deterministic, wall time is not.
    /// </summary>
    public long BytesScanned => _bytesScanned;

    private void ReportRejection()
    {
        _rejectedReportedFields++;
        MeteringDiagnostics.RejectedReports.Add(1, new KeyValuePair<string, object?>(
            MeteringDiagnostics.RejectedReasonTag, MeteringDiagnostics.AboveCeilingReason));
    }

    public void Observe(ReadOnlySpan<byte> utf8Chunk, bool endOfStream)
    {
        if ((_flags & (UsageClosed | MalformedTail)) != 0)
        {
            return;
        }

        var required = _length + utf8Chunk.Length;
        if (required > _buffer.Length)
        {
            var size = Math.Max(8192, _buffer.Length);
            while (size < required)
            {
                size *= 2;
            }

            Array.Resize(ref _buffer, size);
        }

        utf8Chunk.CopyTo(_buffer.AsSpan(_length));
        _length += utf8Chunk.Length;

        if (_open != OpenToken.None)
        {
            var carryStart = _openPos;
            if (!AdvanceOpenToken())
            {
                _bytesScanned += _length - carryStart;
                if (endOfStream)
                {
                    // The stream ends inside the token: unmetered from here, exactly
                    // where the old final-block pass threw.
                    _flags |= MalformedTail;
                    Release();
                }

                return; // token still open: the new bytes are consumed, cost is O(new)
            }

            _bytesScanned += _openPos - carryStart;
            _open = OpenToken.None; // closed: the reader consumes the token once below
        }

        // One construction for both paths: _state is default until a park fills it, and
        // the state ctor carries the default JsonReaderOptions (same instance the old
        // fresh-path ctor passed explicitly). isFinalBlock MUST be endOfStream here:
        // the (span, options) overload the pre-F-2 code used treats every pass as final,
        // which is exactly the quirk this rewrite removes.
        // The span MUST start at _resumePos — the parked token's start (witnessed:
        // handing the parked state the buffer from byte 0 throws "Expected depth to be
        // zero" on the final block; the same state over the suffix from the token start
        // consumes every byte). All offsets the reader reports below are relative to it.
        var reader = new Utf8JsonReader(_buffer.AsSpan(_resumePos, _length - _resumePos), endOfStream, _state);
        _bytesScanned += _length - _resumePos;
        var documentDone = false;
        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.PropertyName when reader.CurrentDepth == 1:
                        _flags = (byte)(_flags & ~(InUsage | AwaitingInput | AwaitingOutput));
                        if (reader.ValueTextEquals(UsageName))
                        {
                            _flags |= InUsage;
                        }

                        break;

                    case JsonTokenType.PropertyName when (_flags & InUsage) != 0 && reader.CurrentDepth == 2:
                        _flags = (byte)(_flags & ~(AwaitingInput | AwaitingOutput));
                        if (reader.ValueTextEquals(inputName))
                        {
                            _flags |= AwaitingInput;
                        }

                        if (reader.ValueTextEquals(outputName))
                        {
                            _flags |= AwaitingOutput;
                        }

                        break;

                    case JsonTokenType.Number when (_flags & InUsage) != 0 && reader.CurrentDepth == 2:
                        // A non-positive count is not a report (the field stays null): a
                        // hostile or buggy body must never drive a monotonic counter down.
                        // A number outside the long range is not a report either:
                        // TryGetInt64 declines instead of throwing, so the parse window
                        // stays open and a good field later in the same body is still
                        // counted (the decline-is-not-failure stance the Anthropic readers share).
                        // F-1: a count above CredProx:Metering:MaxReportedTokensPerField is
                        // refused too — counted in credprox.usage.rejected_reports, never clamped.
                        if ((_flags & AwaitingInput) != 0)
                        {
                            if (reader.TryGetInt64(out var inputTokens) && inputTokens > 0)
                            {
                                if (inputTokens > _maxTokensPerField)
                                {
                                    ReportRejection();
                                }
                                else
                                {
                                    _inputTokens = inputTokens;
                                    _flags |= ReportedInput;
                                }
                            }
                        }
                        else if ((_flags & AwaitingOutput) != 0)
                        {
                            if (reader.TryGetInt64(out var outputTokens) && outputTokens > 0)
                            {
                                if (outputTokens > _maxTokensPerField)
                                {
                                    ReportRejection();
                                }
                                else
                                {
                                    _outputTokens = outputTokens;
                                    _flags |= ReportedOutput;
                                }
                            }
                        }

                        _flags = (byte)(_flags & ~(AwaitingInput | AwaitingOutput));
                        break;

                    case JsonTokenType.StartObject when (_flags & InUsage) != 0 && reader.CurrentDepth == 2:
                    case JsonTokenType.StartArray when (_flags & InUsage) != 0 && reader.CurrentDepth == 2:
                        // The *_tokens_details objects (and any other nested value inside
                        // usage): any number deeper down is not a top-level usage field —
                        // reasoning_tokens lives here and is already counted by the
                        // provider inside completion_tokens. Un-pair until the next field.
                        _flags = (byte)(_flags & ~(AwaitingInput | AwaitingOutput));
                        break;

                    case JsonTokenType.EndObject when (_flags & InUsage) != 0 && reader.CurrentDepth == 1:
                        // Closes the usage object itself; a nested object closing at depth 2
                        // is not the end of usage.
                        _flags |= UsageClosed;
                        _flags = (byte)(_flags & ~InUsage);
                        break;

                    case JsonTokenType.EndObject when reader.CurrentDepth == 0:
                    case JsonTokenType.EndArray when reader.CurrentDepth == 0:
                    // A root scalar IS the whole document (the pre-F-2 engine treated it
                    // as fully-consumed too).
                    case JsonTokenType.Number when reader.CurrentDepth == 0:
                    case JsonTokenType.String when reader.CurrentDepth == 0:
                    case JsonTokenType.True when reader.CurrentDepth == 0:
                    case JsonTokenType.False when reader.CurrentDepth == 0:
                    case JsonTokenType.Null when reader.CurrentDepth == 0:
                        documentDone = true;
                        break;
                }

                if ((_flags & UsageClosed) != 0)
                {
                    Release(); // closed: nothing left to carry
                    return;
                }
            }
        }
        catch (JsonException)
        {
            // Malformed past the last complete token ends the attempt: unmetered from
            // here, never guessed. The old engine re-threw this on every final pass
            // forever; metering nothing further is the same observable, and the bytes no
            // longer need to be held.
            _flags |= MalformedTail;
            Release();
            return;
        }

        // Read() returned false without throwing.
        if (endOfStream)
        {
            // Final block: a parked token would have thrown above, so this is a completed
            // document (with or without usage): the attempt is over.
            Release();
            return;
        }

        if (documentDone)
        {
            if (_resumePos + reader.BytesConsumed == _length)
            {
                // The document ended exactly at the chunk edge: next pass starts fresh,
                // exactly as the pre-F-2 reset did.
                _state = default;
                _resumePos = 0;
                _flags = (byte)(_flags & ~(InUsage | AwaitingInput | AwaitingOutput));
                _length = 0;
                return;
            }

            // Bytes sit behind the completed document: the old engine threw at them on
            // every pass and metered nothing further — same terminal, no memory held.
            _flags |= MalformedTail;
            Release();
            return;
        }

        // Read() parked without throwing: BytesConsumed rewound to the open token's
        // start, relative to THIS pass's span. Convert to an absolute buffer position —
        // that position is both the arm point and the next resume point (the resume span
        // must start exactly there, see the construction above).
        _state = reader.CurrentState;
        var tokenStart = _resumePos + (int)reader.BytesConsumed;
        _resumePos = tokenStart;
        if (tokenStart < _length)
        {
            // Parked mid-token with bytes of that token in hand: arm the carry-over so
            // every later chunk costs its own new bytes only. The classification reads
            // the token's FIRST byte; the carry-over never reads its meaning.
            switch (_buffer[tokenStart])
            {
                case (byte)'"':
                    _open = OpenToken.String;
                    _openPos = tokenStart + 1; // the opening quote is not content
                    _flags = (byte)(_flags & ~OpenEscape);
                    break;
                case >= (byte)'0' and <= (byte)'9' or (byte)'-':
                    _open = OpenToken.Number;
                    _openPos = tokenStart;
                    break;
                case >= (byte)'a' and <= (byte)'z':
                    _open = OpenToken.Literal; // only true/false/null start lowercase
                    _openPos = tokenStart;
                    break;
                default:
                    // An unclassifiable park (the next token has not started yet): plain
                    // resume; an open token arms the carry-over on a later pass.
                    break;
            }

            if (_open != OpenToken.None)
            {
                // Consume what is already here; it cannot close before _length (the
                // reader would have finished the token), so this just parks the
                // carry-over at the buffer end.
                AdvanceOpenToken();
            }
        }
    }

    /// <summary>
    /// Advances the open-token carry-over from <see cref="_openPos"/> to the buffer end,
    /// returning true once the token's terminator is seen. The reader remains the judge
    /// of what the token MEANS — this loop only knows where it ends: strings end at an
    /// unescaped quote (the escape flag carried across chunks), numbers end at the first
    /// byte outside the number grammar, literals at the first byte outside a-z.
    /// </summary>
    private bool AdvanceOpenToken()
    {
        var buffer = _buffer;
        var i = _openPos;
        switch (_open)
        {
            case OpenToken.String:
                for (; i < _length; i++)
                {
                    var b = buffer[i];
                    if ((_flags & OpenEscape) != 0)
                    {
                        _flags = (byte)(_flags & ~OpenEscape);
                    }
                    else if (b == (byte)'\\')
                    {
                        _flags |= OpenEscape;
                    }
                    else if (b == (byte)'"')
                    {
                        _openPos = i + 1;
                        return true;
                    }
                }

                _openPos = i;
                return false;

            case OpenToken.Number:
                for (; i < _length; i++)
                {
                    if (!IsNumberByte(buffer[i]))
                    {
                        _openPos = i; // the delimiter belongs to the reader
                        return true;
                    }
                }

                _openPos = i;
                return false;

            default: // OpenToken.Literal
                for (; i < _length; i++)
                {
                    if (buffer[i] is not (>= (byte)'a' and <= (byte)'z'))
                    {
                        _openPos = i;
                        return true;
                    }
                }

                _openPos = i;
                return false;
        }
    }

    private static bool IsNumberByte(byte b) =>
        b is >= (byte)'0' and <= (byte)'9'
        or (byte)'+' or (byte)'-' or (byte)'.' or (byte)'e' or (byte)'E';

    private void Release()
    {
        // The flags are deliberately untouched: UsageClosed and MalformedTail are
        // sticky across Release, and a closed attempt still reports what it saw —
        // exactly as the bool fields were before the packing.
        _buffer = NoBytes;
        _length = 0;
        _state = default;
        _resumePos = 0;
        _open = OpenToken.None;
    }
}

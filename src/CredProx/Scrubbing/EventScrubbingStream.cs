using System.Buffers;

namespace CredProx;

/// <summary>
/// The <c>text/event-stream</c> framing of response scrubbing: bytes
/// flow out as each complete SSE event (<c>␊␊</c> / <c>␍␊␍␊</c> and the other
/// spec line-terminator spellings) is available, with every registered secret inside
/// the event replaced by <c>[redacted]</c>. This keeps streaming latency — the matcher
/// never holds an event back waiting for bytes that will only arrive with the next one
/// (the SSE timing guarantee) — while still removing credentials an upstream
/// reflects inside an event.
/// </summary>
/// <remarks>
/// <para>
/// The price of the framing is documented: a secret split <em>across an event
/// boundary</em> is not caught — each event is matched on its own bytes, so the
/// half-patterns in neighbouring events stay byte-identical. Within one event the
/// matching is exact bytes over the UTF-8 encodings of the registered values, longest
/// match first, exactly like <see cref="ScrubbingStream"/>, and through JSON escapes
/// (<c>\uXXXX</c> and the short escapes) as for a JSON body, since event payloads are
/// usually JSON.
/// </para>
/// <para>
/// A single event larger than <see cref="MaxEventBufferBytes"/> (a pathological
/// upstream that never terminates an event) degrades safely to byte-stream semantics:
/// everything up to the hold-back tail — bytes that can no longer begin a match — is
/// scrubbed and emitted, and buffering continues. Memory is therefore bounded by the
/// cap plus one chunk, never by the stream.
/// </para>
/// </remarks>
internal sealed class EventScrubbingStream : PooledScrubbingStream
{
    internal const int MaxEventBufferBytes = 64 * 1024;

    private int _searchStart; // delimiter search may resume here; earlier bytes hold no new boundary
    private int _pendingStart; // window head; consumed bytes stay as dead headroom until a fill compacts them

    public EventScrubbingStream(Stream inner, IReadOnlyList<string> secrets, ArrayPool<byte>? pool = null)
        : base(inner, secrets, pool, nameof(EventScrubbingStream))
    {
    }

    /// <summary>
    /// Bytes the pending buffer has physically moved — compaction and grow only; the
    /// cursor means emission never moves it. Witness for the coalesced-event shift bound
    /// test, which pins the linear shape the per-event down-shift used to break.
    /// </summary>
    internal long PendingShiftBytes { get; private set; }

    private protected override async ValueTask AdvanceAsync(CancellationToken cancellationToken)
    {
        // Complete event at the head of the buffer? The event bytes — boundary
        // included — are scrubbed as a unit and emitted as soon as they are
        // whole.
        var eventEnd = FindEventBoundary(_pending.AsSpan(_pendingStart, _pendingLength), _searchStart);
        if (eventEnd > 0)
        {
            EmitBatch(eventEnd, eventEnd);
            return;
        }

        if (_innerEof)
        {
            // No boundary is coming: the remainder is the final (unterminated)
            // event — scrub and flush it.
            EmitBatch(_pendingLength, _pendingLength);
            return;
        }

        var before = _pendingLength;
        await FillPendingAsync(cancellationToken).ConfigureAwait(false);

        // Dispose landed while the fill was parked: the bytes this inner read
        // wrote live in a buffer whose return dispose deferred to this
        // reader's finally. Never emit them — fail closed instead.
        ThrowIfDisposed();

        // A boundary's last byte may have landed in this fill while its first
        // bytes are already buffered — resume the search from the previous
        // fill's tail.
        _searchStart = Math.Max(0, before - 3);

        // Pathological upstream: an event that never terminates. Emit what can
        // no longer begin a match (byte-stream hold-back semantics) and keep
        // going — memory stays bounded by the cap plus one chunk.
        if (!_innerEof && _pendingLength > MaxEventBufferBytes)
        {
            // The floor plus a trailing partial JSON escape (5 bytes), as in the
            // byte-stream framing: a match may start at the last floor bytes and
            // its escaped tail completes past the boundary.
            var safeEmit = _pendingLength - (_maxPatternLength - 1 + 5);
            if (safeEmit > 0)
            {
                EmitBatch(safeEmit, _pendingLength);
            }
        }
    }

    private async ValueTask FillPendingAsync(CancellationToken cancellationToken)
    {
        if (_innerEof)
        {
            return;
        }

        // Compaction is the window's ONLY physical move, and only when the tail has no
        // room left for a chunk: consumed headroom is reclaimed once per fill here, never
        // once per emitted event (the per-emit down-shift was quadratic work per coalesced
        // buffer load of tiny events).
        if (_pendingCapacity - (_pendingStart + _pendingLength) < ChunkSize && _pendingStart > 0)
        {
            _pending.AsSpan(_pendingStart, _pendingLength).CopyTo(_pending);
            PendingShiftBytes += _pendingLength;
            _pendingStart = 0;
        }

        if (_pendingCapacity - (_pendingStart + _pendingLength) < ChunkSize)
        {
            GrowPending();
        }

        var tail = _pendingStart + _pendingLength;
        var read = await _inner
            .ReadAsync(_pending.AsMemory(tail, _pendingCapacity - tail), cancellationToken)
            .ConfigureAwait(false);
        if (read == 0)
        {
            _innerEof = true;
        }
        else
        {
            _pendingLength += read;
        }
    }

    /// <summary>
    /// Grows pending by rent-copy: the new logical capacity equals what
    /// <c>Array.Resize</c> used to set, so fill pacing and the cap-plus-one-chunk
    /// bound are unchanged even though the pool bucket may be larger. The old
    /// buffer held RAW bytes — cleared on return (hazard: pooled secrets cross requests).
    /// Runs only while this caller's read reservation is held, so a racing
    /// dispose defers its pending return: the old-buffer return below can never
    /// double-return against dispose.
    /// </summary>
    private void GrowPending()
    {
        var newCapacity = _pendingLength + (2 * ChunkSize);
        var grown = _pool.Rent(newCapacity);
        Buffer.BlockCopy(_pending, _pendingStart, grown, 0, _pendingLength);
        PendingShiftBytes += _pendingLength;
        _pool.Return(_pending, clearArray: true);
        _pending = grown;
        _pendingCapacity = newCapacity;
        _pendingStart = 0;
    }

    /// <summary>
    /// Scrubs the window's first <c>emitLength</c> bytes into the output buffer — matches
    /// that are fully present in the window's first <c>lookAheadTo</c> bytes and start
    /// before the boundary consume their tail (the cap-degradation case). The consumed
    /// prefix becomes dead headroom: the window cursor advances instead of the remainder
    /// being down-shifted, so emitting one of many whole events that share a buffer load
    /// costs that event's work, not the whole remainder's (the fill compacts headroom at
    /// most once per fill — never per event).
    /// </summary>
    private void EmitBatch(int emitLength, int lookAheadTo)
    {
        // Event payloads are usually JSON, so an event holding a JSON escape is matched
        // through it; other events pay one scan.
        var window = _pending.AsSpan(_pendingStart, lookAheadTo);
        var (batch, batchLength, consumedThrough, replacements) = SecretScrubber.ContainsJsonEscape(window)
            ? SecretScrubber.ScrubBatchEscaped(window, emitLength, _patterns, _replacement, _pool)
            : SecretScrubber.ScrubBatch(window, emitLength, _patterns, _replacement, _pool);

        SetOutput(batch, batchLength);
        ReportRedactions(replacements);

        _pendingStart += consumedThrough;
        _pendingLength -= consumedThrough;
        _searchStart = 0;
    }

    /// <summary>
    /// Offset just past a blank-line event boundary at or after <paramref name="start"/>
    /// or <c>-1</c> when none is complete yet. <c>␊</c> and <c>␍</c> never occur inside a
    /// multi-byte UTF-8 sequence, so scanning raw bytes is safe across read boundaries.
    /// Recognised spellings: <c>␊␊</c>, <c>␊␍␊</c>, <c>␍␊␍␊</c>, <c>␍␍␊</c>.
    /// </summary>
    private static int FindEventBoundary(ReadOnlySpan<byte> buffer, int start)
    {
        for (var i = Math.Max(0, start); i < buffer.Length; i++)
        {
            switch (buffer[i])
            {
                case (byte)'\n':
                    if (i + 1 < buffer.Length && buffer[i + 1] == (byte)'\n')
                    {
                        return i + 2;
                    }

                    if (i + 2 < buffer.Length && buffer[i + 1] == (byte)'\r' && buffer[i + 2] == (byte)'\n')
                    {
                        return i + 3;
                    }

                    break;

                case (byte)'\r':
                    if (i + 3 < buffer.Length
                        && buffer[i + 1] == (byte)'\n' && buffer[i + 2] == (byte)'\r' && buffer[i + 3] == (byte)'\n')
                    {
                        return i + 4;
                    }

                    if (i + 2 < buffer.Length && buffer[i + 1] == (byte)'\r' && buffer[i + 2] == (byte)'\n')
                    {
                        return i + 3;
                    }

                    // A CR-only stream ends an event at a lone CR pair; holding it
                    // until the buffer fills would stall token-by-token streaming.
                    if (i + 1 < buffer.Length && buffer[i + 1] == (byte)'\r')
                    {
                        return i + 2;
                    }

                    break;
            }
        }

        return -1;
    }

}

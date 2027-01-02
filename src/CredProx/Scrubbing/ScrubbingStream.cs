using System.Buffers;

namespace CredProx;

/// <summary>
/// A read stream that removes every occurrence of the request's injected secret values
/// from the bytes flowing through it, replacing each with <c>[redacted]</c>
/// (<see cref="AuditRedactor.Masked"/>).
/// </summary>
/// <remarks>
/// <para>
/// Streaming-aware by construction: at most one read chunk plus the longest secret and
/// the current output batch are held — never the whole body. A match split across read
/// boundaries is still found: the last (longest secret − 1) bytes are held back until
/// the next fill, because no complete match can end before them.
/// </para>
/// <para>
/// Matching is exact bytes over UTF-8 encodings of the registered values — the registry
/// stores the raw and the URL-encoded form, nothing else is transformed here. Where two
/// patterns start at the same position the longest wins (patterns are tried longest
/// first); matches never overlap.
/// </para>
/// <para>
/// In escaped-echo mode (opened for JSON response bodies) the matcher additionally
/// reads through <c>\uXXXX</c> escapes — four hex digits, either case, surrogate pairs
/// combined — and replaces the original escaped bytes the view span maps to, so a
/// vendor's JSON encoder cannot echo a credential past the scrubber and the body stays
/// exactly as parseable as it arrived. Malformed escapes are ordinary text. A body with
/// no escape at all pays one scan for the backslash-u shape and matches as before.
/// HTML bodies read through character references the same way
/// (<see cref="HtmlReferenceView"/>).
/// </para>
/// </remarks>
internal sealed class ScrubbingStream : PooledScrubbingStream
{
    private readonly EchoEscaping _escaping;

    /// <summary>
    /// Wraps the upstream response stream so every read and write passes through
    /// the scrubber before the caller or the wire sees it.
    /// </summary>
    /// <param name="inner">The upstream response stream.</param>
    /// <param name="secrets">The registered values, raw and URL-encoded forms.</param>
    /// <param name="escaping">
    /// The encoding to match through as well as the raw bytes: JSON escapes for JSON
    /// bodies, character references for HTML, where a vendor encoder renders echoed bytes
    /// that way.
    /// </param>
    /// <param name="pool">The byte pool for the pending and batch buffers.</param>
    public ScrubbingStream(Stream inner, IReadOnlyList<string> secrets, EchoEscaping escaping = EchoEscaping.None, ArrayPool<byte>? pool = null)
        : base(inner, secrets, pool, nameof(ScrubbingStream))
    {
        _escaping = escaping;
    }

    private protected override async ValueTask AdvanceAsync(CancellationToken cancellationToken)
    {
        await FillPendingAsync(cancellationToken).ConfigureAwait(false);

        // Dispose landed while the fill was parked: the bytes this inner read
        // wrote live in a buffer whose return dispose deferred to this
        // reader's finally. Never emit them — fail closed instead.
        ThrowIfDisposed();

        // Hold back the tail that could still complete a match started before
        // the emit boundary; at EOF there is nothing more coming, so emit it
        // all. The floor is the raw longest-match bound: a match may start at
        // the last floor bytes of the window. Escaped mode must hold back the
        // floor PLUS the worst-case trailing PARTIAL escape, because a secret
        // whose leading bytes are raw and whose last character is the escaped one
        // splits across the boundary: the raw prefix alone is up to floor bytes
        // and the partial escape adds up to 5 more (JSON: '\', 'u', three hexits)
        // or one HTML reference's longest spelling. The no-full-escape fast path
        // cannot see a partial escape — ContainsJsonEscape only fires on a
        // COMPLETE \uXXXX — so a max() of the two would let the raw prefix stream
        // before the escape re-decodes it.
        // Undecided tails and boundary prefixes of real matches are capped per
        // batch inside SecretScrubber.ScrubBatchEscaped via the BuildView map.
        var floor = _maxPatternLength - 1;
        var holdback = _innerEof ? 0 : _escaping switch
        {
            EchoEscaping.Json => floor + 5,
            EchoEscaping.Html => floor + HtmlReferenceView.MaxReferenceLength - 1,
            _ => floor,
        };
        var emitLength = _pendingLength - holdback;
        if (emitLength <= 0)
        {
            return;
        }

        BuildOutputBatch(emitLength);
    }

    private async ValueTask FillPendingAsync(CancellationToken cancellationToken)
    {
        if (_innerEof)
        {
            return;
        }

        if (_pendingCapacity - _pendingLength < ChunkSize)
        {
            GrowPending();
        }

        var read = await _inner
            .ReadAsync(_pending.AsMemory(_pendingLength, _pendingCapacity - _pendingLength), cancellationToken)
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
    /// <c>Array.Resize</c> used to set, so fill pacing and holdback timing are
    /// unchanged even though the pool bucket may be larger. The old buffer held
    /// RAW bytes — cleared on return (hazard: pooled secrets cross requests).
    /// Runs only while this caller's read reservation is held, so a racing
    /// dispose defers its pending return: the old-buffer return below can never
    /// double-return against dispose.
    /// </summary>
    private void GrowPending()
    {
        var newCapacity = _pendingLength + (2 * ChunkSize);
        var grown = _pool.Rent(newCapacity);
        Buffer.BlockCopy(_pending, 0, grown, 0, _pendingLength);
        _pool.Return(_pending, clearArray: true);
        _pending = grown;
        _pendingCapacity = newCapacity;
    }

    private void BuildOutputBatch(int emitLength)
    {
        // Escaped mode engages the view matcher only when the window actually holds an
        // escape or reference: plain bodies pay a single scan, not a copy.
        // The view matcher still tries the raw window at every byte, so it finds every
        // literal secret the plain matcher would.
        var window = _pending.AsSpan(0, _pendingLength);
        var (batch, batchLength, consumedThrough, replacements) =
            _escaping switch
            {
                EchoEscaping.Json when SecretScrubber.ContainsJsonEscape(window) =>
                    SecretScrubber.ScrubBatchEscaped(window, emitLength, _patterns, _replacement, _pool),
                EchoEscaping.Html when HtmlReferenceView.Contains(window) =>
                    SecretScrubber.ScrubBatchEscaped(window, emitLength, _patterns, _replacement, _pool, EchoEscaping.Html),
                _ => SecretScrubber.ScrubBatch(window, emitLength, _patterns, _replacement, _pool),
            };

        SetOutput(batch, batchLength);
        ReportRedactions(replacements);

        // Keep only the still-held tail in the pending buffer.
        var remaining = _pendingLength - consumedThrough;
        if (remaining > 0)
        {
            _pending.AsSpan(consumedThrough, remaining).CopyTo(_pending);
        }

        _pendingLength = remaining;
    }
}

using System.Buffers;

namespace CredProx;

/// <summary>
/// The shared shell of the response scrubbing streams: a read-only, non-seekable view over
/// the upstream body that owns the pooled pending buffer (RAW upstream bytes) and the output
/// batch (scrubbed bytes) and their lifecycle. A subclass supplies the framing: how pending
/// is filled and which prefix of it is scrubbed into the next batch.
/// </summary>
/// <remarks>
/// Both buffers may hold secret bytes, so every return to the pool clears. A read takes a
/// reservation before it touches either buffer; dispose returns a buffer only while no
/// reservation is held and otherwise hands the return to the last reader out, so a
/// pool-owned array never has a second owner.
/// </remarks>
internal abstract class PooledScrubbingStream : Stream
{
    private protected const int ChunkSize = 16 * 1024;

    private protected readonly Stream _inner;
    private protected readonly ArrayPool<byte> _pool;
    private protected readonly byte[][] _patterns; // UTF-8 bytes, non-empty, longest first
    private protected readonly byte[] _replacement;
    private protected readonly int _maxPatternLength;

    // Set by the response scrub feature so a redaction found while the body streams is
    // counted against the request's route and credential the moment it happens, not at
    // dispose: the counter is a live signal, and the body may never be fully read.
    internal Action<int>? OnRedactions { get; set; }

    private protected void ReportRedactions(int count)
    {
        if (count > 0)
        {
            OnRedactions?.Invoke(count);
        }
    }

    // Pooled; ever-held RAW (unscrubbed) response bytes — must return clearArray: true.
    private protected byte[] _pending;
    private protected int _pendingCapacity; // logical capacity: the pool bucket may be larger
    private protected int _pendingLength;
    private protected bool _innerEof;

    private readonly string _objectName; // the concrete stream's name, reported by ObjectDisposedException
    private int _pendingReturned; // Interlocked once-claim: the pending pool.Return runs at most once
    private int _disposed; // set once at dispose; fail-closed for new and resumed reads
    private int _readersInFlight; // reservations covering reads whose destination is _pending
    private byte[]? _output;
    private int _outputPosition;
    private int _outputLength;

    private protected PooledScrubbingStream(Stream inner, IReadOnlyList<string> secrets, ArrayPool<byte>? pool, string objectName)
    {
        ArgumentNullException.ThrowIfNull(inner);
        ArgumentNullException.ThrowIfNull(secrets);

        _objectName = objectName;
        _inner = inner;
        _pool = pool ?? ArrayPool<byte>.Shared;
        _patterns = SecretScrubber.CompilePatterns(secrets);
        _replacement = SecretScrubber.Replacement;
        _maxPatternLength = _patterns.Length == 0 ? 0 : _patterns[0].Length;
        _pending = _pool.Rent(2 * ChunkSize);
        _pendingCapacity = 2 * ChunkSize;
    }

    public override bool CanRead => _inner.CanRead;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override int Read(byte[] buffer, int offset, int count) =>
        Read(buffer.AsSpan(offset, count));

    public override int Read(Span<byte> destination)
    {
        // The sync path exists for Stream consumers that never go async; the copy is
        // its cost (Span cannot alias the Memory the produce loop needs).
        var buffer = new byte[destination.Length];
        var read = ProduceAsync(buffer, CancellationToken.None).AsTask().GetAwaiter().GetResult();
        buffer.AsSpan(0, read).CopyTo(destination);
        return read;
    }

    public override ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default) =>
        ProduceAsync(destination, cancellationToken);

    public override void Flush()
    {
        // A read view over the upstream stream: nothing to flush.
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(ReadOnlySpan<byte> buffer) => throw new NotSupportedException();

    public override void WriteByte(byte value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            ReturnLiveBatch();
            _inner.Dispose();
        }

        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        ReturnLiveBatch();
        await _inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Moves the stream one step forward: either reads more upstream bytes into pending or
    /// scrubs a ready prefix of pending into a batch through <see cref="SetOutput"/>. Runs
    /// under the caller's read reservation, so it may grow, refill and return the old pending
    /// buffer without racing dispose. After any await it must call
    /// <see cref="ThrowIfDisposed"/> before emitting: bytes read across a dispose are never
    /// emitted.
    /// </summary>
    private protected abstract ValueTask AdvanceAsync(CancellationToken cancellationToken);

    /// <summary>Publishes a freshly scrubbed batch as the live output slot.</summary>
    private protected void SetOutput(byte[] batch, int length)
    {
        _output = batch;
        _outputPosition = 0;
        _outputLength = length;
    }

    private protected void ThrowIfDisposed()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            throw new ObjectDisposedException(_objectName);
        }
    }

    /// <summary>
    /// Returns the live buffers — the never-fully-drained batch (abort, cancellation
    /// early dispose) and the pending buffer — to the pool. Exchange guards make the
    /// returns happen exactly once even if both Dispose overloads run; a drained batch
    /// is already gone via <see cref="CopyOutput"/>. Both clear on return: either may
    /// have held secret bytes. The pending return transfers ownership instead of
    /// racing a parked read: see <see cref="ReturnPendingIfIdle"/>.
    /// </summary>
    private void ReturnLiveBatch()
    {
        // Publish dispose before reading the counter. The increment-then-check in
        // ProduceAsync and this set-then-read form an exclusion handshake: either a
        // reader sees the dispose and abandons its reservation untouched, or dispose
        // sees the reader and defers the pending return to that reader's finally.
        Interlocked.Exchange(ref _disposed, 1);

        // The output cursor is left alone: only a reader under its reservation writes
        // it, so a read racing this dispose copies from a consistent position and
        // length. Resetting it here let that read resend a batch from offset 0, or see
        // an empty slot and return 0, which a caller takes as a clean end of stream.
        // Every read that starts after this point throws before it looks at the cursor.
        ReturnOutputIfIdle();
        ReturnPendingIfIdle();
    }

    /// <summary>
    /// the batch slot gets the same ownership transfer as the pending buffer.
    /// A reader inside <see cref="CopyOutput"/> holds a reservation and is indexing
    /// the live batch; returning it now would let a re-rent hand this request's
    /// (redacted) bytes to another owner mid-copy. Dispose takes the batch only
    /// while idle; otherwise the last reader's finally does. The winning
    /// <c>Exchange</c> is itself the once-claim for the batch instance — mirrors
    /// <see cref="CopyOutput"/>'s drain return, so no second flag — and a disposed
    /// stream never refills the slot.
    /// </summary>
    private void ReturnOutputIfIdle()
    {
        if (Interlocked.CompareExchange(ref _readersInFlight, 0, 0) == 0)
        {
            var batch = Interlocked.Exchange(ref _output, null);
            if (batch != null)
            {
                _pool.Return(batch, clearArray: true);
            }
        }
    }

    /// <summary>
    /// Returns the pending buffer once, and only while no read is in flight: a
    /// parked <c>_inner.ReadAsync</c> is still free to write RAW response bytes into
    /// it, and a pool-owned array must never have a second writer (hazard 2). When a
    /// reader holds a reservation, the return transfers to its finally — the last
    /// reader out performs the single cleared return.
    /// </summary>
    private void ReturnPendingIfIdle()
    {
        if (Interlocked.CompareExchange(ref _readersInFlight, 0, 0) == 0
            && Interlocked.Exchange(ref _pendingReturned, 1) == 0)
        {
            _pool.Return(_pending, clearArray: true);
        }
    }

    private async ValueTask<int> ProduceAsync(Memory<byte> destination, CancellationToken cancellationToken)
    {
        // Take the read reservation first, then check disposed — the Interlocked
        // pair with ReturnLiveBatch excludes the interleaving where this read is
        // issued into _pending after dispose already returned it. A read after
        // dispose must not touch the buffers: they are back in a pool that may
        // already hand them to another request. Fail as the base Stream does
        // before any probe or pass-through semantics.
        Interlocked.Increment(ref _readersInFlight);
        try
        {
            if (Interlocked.CompareExchange(ref _disposed, 0, 0) != 0)
            {
                throw new ObjectDisposedException(_objectName);
            }

            if (destination.IsEmpty)
            {
                return 0;
            }

            // Defensive: with nothing to remove, pass bytes straight through. The
            // pipeline gates on a non-empty registry, so this path should never run.
            if (_patterns.Length == 0)
            {
                return await _inner.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
            }

            while (true)
            {
                // Re-check every iteration: a dispose landing mid-loop stops the
                // produce loop at once instead of refilling a returned buffer.
                ThrowIfDisposed();

                if (_outputPosition < _outputLength)
                {
                    return CopyOutput(destination.Span);
                }

                if (_pendingLength == 0 && _innerEof)
                {
                    return 0; // everything read, everything emitted
                }

                await AdvanceAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            // Last reader out after dispose performs the deferred, single, cleared
            // returns. Both buffers are
            // cleared on the way out, which is the discard.
            if (Interlocked.Decrement(ref _readersInFlight) == 0
                && Interlocked.CompareExchange(ref _disposed, 0, 0) != 0)
            {
                if (Interlocked.Exchange(ref _pendingReturned, 1) == 0)
                {
                    _pool.Return(_pending, clearArray: true);
                }

                var batch = Interlocked.Exchange(ref _output, null);
                if (batch != null)
                {
                    _pool.Return(batch, clearArray: true);
                }
            }
        }
    }

    /// <summary>
    /// Runs after a read has claimed the live batch and before it copies, so a test can
    /// dispose at exactly that point; null in production.
    /// </summary>
    internal Action? OutputCopyStarting { get; set; }

    private int CopyOutput(Span<byte> destination)
    {
        // Runs under this reader's reservation, so a dispose landing mid-call defers the
        // batch return to this reader and leaves the cursor alone: the copy below
        // finishes from a consistent position and length. A reader resuming into an
        // already disposed stream copies nothing.
        if (Volatile.Read(ref _disposed) != 0)
        {
            throw new ObjectDisposedException(_objectName);
        }

        var output = Volatile.Read(ref _output);
        if (output == null)
        {
            // The contract says ObjectDisposedException, never NullReferenceException.
            throw new ObjectDisposedException(_objectName);
        }

        OutputCopyStarting?.Invoke();

        var position = _outputPosition;
        var length = _outputLength;
        var count = Math.Min(length - position, destination.Length);
        output.AsSpan(position, count).CopyTo(destination);
        _outputPosition = position + count;
        if (_outputPosition == length)
        {
            // Batch fully copied out: returned cleared (it carried response bytes).
            // Exchange-first so a racing dispose cannot double-return.
            var finished = Interlocked.Exchange(ref _output, null);
            if (finished != null)
            {
                _pool.Return(finished, clearArray: true);
            }

            _outputPosition = 0;
            _outputLength = 0;
        }

        return count;
    }
}

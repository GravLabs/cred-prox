using System.Buffers;
using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Mutation-triage kill cells for the two scrubbing streams: the pool contract on an
/// UNDRAINED live batch (both dispose paths, both streams), the fail-closed guard that must
/// fire when a dispose lands while a read is parked inside an inner fill, the escaped-mode
/// partial-escape floor, the escaped-mode selection (a plain body that merely LOOKS like a
/// \uXXXX escape must stay literal), the pending-buffer growth copy and its pooled return,
/// and the EventScrubbingStream final-event flush when the stream ends mid-event.
/// Each expectation is the documented contract of the real code.
/// </summary>
public sealed class CredProxScrubbingStreamKillTests
{
    private const string Secret = "s3cr3t";
    private const string Masked = "[redacted]";

    /// <summary>Counts every rent and every return; per-array, so double-returns are visible.</summary>
    private sealed class TrackingPool : ArrayPool<byte>
    {
        private readonly Dictionary<byte[], int> _returnCounts = [];
        private readonly object _gate = new();
        public int Rents;
        public int TotalReturns;
        public int ReturnsWithoutClear;

        public IReadOnlyDictionary<byte[], int> ReturnCounts
        {
            get { lock (_gate) { return new Dictionary<byte[], int>(_returnCounts); } }
        }

        public override byte[] Rent(int minimumByteSize)
        {
            lock (_gate)
            {
                Rents++;
            }

            return new byte[Math.Max(minimumByteSize, 1)];
        }

        public override void Return(byte[] array, bool clearArray = false)
        {
            lock (_gate)
            {
                TotalReturns++;
                if (!clearArray)
                {
                    ReturnsWithoutClear++;
                }

                _returnCounts.TryGetValue(array, out var n);
                _returnCounts[array] = n + 1;
            }
        }
    }

    /// <summary>
    /// Serves up to <paramref name="firstLimit"/> bytes, then reports no EOF — every read
    /// parks until <see cref="Release"/> — so the test observes exactly what the scrubber
    /// does while the inner stream is still open (shape copied from JsonEscapedStreamingTests).
    /// </summary>
    private sealed class GatedFeedStream(byte[] data, int firstLimit) : Stream
    {
        private readonly TaskCompletionSource _open = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _position;

        public void Release() => _open.TrySetResult();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }

        public override int Read(Span<byte> destination)
        {
            while (true)
            {
                var cap = _open.Task.IsCompleted ? data.Length : Math.Min(firstLimit, data.Length);
                if (_position < cap)
                {
                    var count = Math.Min(destination.Length, cap - _position);
                    data.AsSpan(_position, count).CopyTo(destination);
                    _position += count;
                    return count;
                }

                if (_open.Task.IsCompleted)
                {
                    return 0;
                }

                _open.Task.Wait(CancellationToken.None);
            }
        }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override async ValueTask<int> ReadAsync(
            Memory<byte> destination, CancellationToken cancellationToken = default)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var cap = _open.Task.IsCompleted ? data.Length : Math.Min(firstLimit, data.Length);
                if (_position < cap)
                {
                    var count = Math.Min(destination.Length, cap - _position);
                    data.AsSpan(_position, count).CopyTo(destination.Span);
                    _position += count;
                    return count;
                }

                if (_open.Task.IsCompleted)
                {
                    return 0;
                }

                await _open.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(ReadOnlySpan<byte> buffer) => throw new NotSupportedException();
        public override void WriteByte(byte value) => throw new NotSupportedException();
    }

    private static void AssertPooledEverythingOnceCleared(TrackingPool pool)
    {
        // Every rented buffer came back, exactly once, cleared.
        Assert.Equal(pool.Rents, pool.TotalReturns);
        Assert.Equal(0, pool.ReturnsWithoutClear);
        Assert.All(pool.ReturnCounts.Values, n => Assert.Equal(1, n));
    }

    private static async Task<string> ReadAllAsync(Stream stream)
    {
        using var ms = new MemoryStream();
        var buf = new byte[4096];
        while (true)
        {
            var n = await stream.ReadAsync(buf);
            if (n == 0)
            {
                break;
            }

            ms.Write(buf, 0, n);
        }

        return Encoding.UTF8.GetString(ms.ToArray());
    }

    [Fact]
    public async Task ScrubbingStream_DisposeWithUndrainedBatch_ReturnsBatchOnceCleared()
    {
        var pool = new TrackingPool();
        var inner = new MemoryStream(Encoding.UTF8.GetBytes("hello " + Secret + " world, this body is comfortably long"));
        var stream = new ScrubbingStream(inner, [Secret], escaping: EchoEscaping.None, pool: pool);
        var buf = new byte[16];
        Assert.True(await stream.ReadAsync(buf) > 0); // produces the batch; most of it stays undrained
        stream.Dispose();
        AssertPooledEverythingOnceCleared(pool);
    }

    [Fact]
    public async Task ScrubbingStream_DisposeAsyncWithUndrainedBatch_ReturnsBatchOnceCleared()
    {
        var pool = new TrackingPool();
        var inner = new MemoryStream(Encoding.UTF8.GetBytes("hello " + Secret + " world, this body is comfortably long"));
        var stream = new ScrubbingStream(inner, [Secret], escaping: EchoEscaping.None, pool: pool);
        var buf = new byte[16];
        Assert.True(await stream.ReadAsync(buf) > 0);
        await stream.DisposeAsync();
        AssertPooledEverythingOnceCleared(pool);
    }

    [Fact]
    public async Task EventScrubbingStream_DisposeWithUndrainedBatch_ReturnsBatchOnceCleared()
    {
        var pool = new TrackingPool();
        var inner = new MemoryStream(Encoding.UTF8.GetBytes("hello " + Secret + " world, this body is comfortably long"));
        var stream = new EventScrubbingStream(inner, [Secret], pool: pool);
        var buf = new byte[16];
        Assert.True(await stream.ReadAsync(buf) > 0);
        stream.Dispose();
        AssertPooledEverythingOnceCleared(pool);
    }

    [Fact]
    public async Task EventScrubbingStream_DisposeAsyncWithUndrainedBatch_ReturnsBatchOnceCleared()
    {
        var pool = new TrackingPool();
        var inner = new MemoryStream(Encoding.UTF8.GetBytes("hello " + Secret + " world, this body is comfortably long"));
        var stream = new EventScrubbingStream(inner, [Secret], pool: pool);
        var buf = new byte[16];
        Assert.True(await stream.ReadAsync(buf) > 0);
        await stream.DisposeAsync();
        AssertPooledEverythingOnceCleared(pool);
    }

    [Fact]
    public async Task ScrubbingStream_DisposeWhileReadParkedInInnerFill_FailsClosed_NotEmits()
    {
        // Only 3 bytes land before the gate parks (below the 5-byte hold-back), so the read
        // is parked inside FillPendingAsync. The dispose lands there; when the fill resumes,
        // the bytes it wrote belong to a disposed pipeline: the reader must fault
        // ObjectDisposedException, NOT emit them.
        var gated = new GatedFeedStream(Encoding.UTF8.GetBytes("xxx" + Secret + "-tail data"), 3);
        var stream = new ScrubbingStream(gated, [Secret]);
        var buf = new byte[512];
        var readTask = stream.ReadAsync(buf);
        await Task.Delay(100);
        Assert.False(readTask.IsCompleted);
        stream.Dispose();
        gated.Release();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => readTask.AsTask());
    }

    [Fact]
    public async Task EventScrubbingStream_DisposeWhileReadParkedInInnerFill_FailsClosed_NotEmits()
    {
        var gated = new GatedFeedStream(Encoding.UTF8.GetBytes("xxx" + Secret + "-tail data"), 3);
        var stream = new EventScrubbingStream(gated, [Secret]);
        var buf = new byte[512];
        var readTask = stream.ReadAsync(buf);
        await Task.Delay(100);
        Assert.False(readTask.IsCompleted);
        stream.Dispose();
        gated.Release();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => readTask.AsTask());
    }

    [Fact]
    public async Task ScrubbingStream_EscapedModeOneCharSecret_ThreeByteBody_WaitsForEof_BeforeEmitting()
    {
        // One-char secret: the raw floor is 0, yet escaped mode must hold back 5 bytes —
        // the worst-case PARTIAL escape the fast path cannot see. While the gate is parked
        // there is no EOF, so NOTHING may be emitted; only Release (EOF) releases the tail.
        var gated = new GatedFeedStream("xyz"u8.ToArray(), 3);
        var stream = new ScrubbingStream(gated, ["a"], escaping: EchoEscaping.Json);
        var buf = new byte[512];
        var readTask = stream.ReadAsync(buf);
        await Task.Delay(100);
        Assert.False(readTask.IsCompleted);
        gated.Release();
        var n = await readTask;
        Assert.Equal("xyz", Encoding.UTF8.GetString(buf, 0, n));
    }

    [Fact]
    public async Task ScrubbingStream_PlainModeLooksLikeJsonEscape_StaysLiteral()
    {
        // Escaping is None: the body merely LOOKS like a \uXXXX escape. It must survive
        // byte-for-byte — the escaped view never engages without the option.
        // (The body here is the eight characters X \ u 0 0 4 1 Y — a JSON escape LOOKALIKE,
        // not the character it would decode to.)
        var inner = new MemoryStream(@"X\u0041Y"u8.ToArray());
        var stream = new ScrubbingStream(inner, ["A"]);
        Assert.Equal(@"X\u0041Y", await ReadAllAsync(stream));
    }

    [Fact]
    public async Task ScrubbingStream_BodyCrossesPendingCapacity_TextExact_EveryBufferReturnedCleared()
    {
        // 100 KB forces at least one pending-buffer growth: the copy must carry every byte
        // and the displaced buffer must go back to the pool cleared.
        var pool = new TrackingPool();
        var prefix = new string('P', 40_000);
        var suffix = new string('T', 59_983);
        var body = prefix + "s3cr3t-long-key" + suffix;
        var inner = new MemoryStream(Encoding.UTF8.GetBytes(body));
        var stream = new ScrubbingStream(inner, ["s3cr3t-long-key"], escaping: EchoEscaping.None, pool: pool);
        Assert.Equal(prefix + Masked + suffix, await ReadAllAsync(stream));
        stream.Dispose(); // the pending buffer comes back at dispose, not at drain
        AssertPooledEverythingOnceCleared(pool);
        Assert.True(pool.Rents >= 3, $"expected growth: at least pending + grown + batch rents, got {pool.Rents}");
    }

    [Fact]
    public async Task EventScrubbingStream_StreamEndsMidEvent_FinalEventIsScrubbedAndFlushed()
    {
        // No terminator after the last event: at EOF the remainder is the final event and
        // must be scrubbed and flushed whole — dropping it loses payload, keeping it raw
        // leaks the secret.
        var inner = new MemoryStream(Encoding.UTF8.GetBytes(@"data: {""k"":""" + Secret + @"""}"));
        var stream = new EventScrubbingStream(inner, [Secret]);
        Assert.Equal(@"data: {""k"":""" + Masked + @"""}", await ReadAllAsync(stream));
    }
}

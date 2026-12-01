using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Cluster S (M56 slice 1d): the disposed-pipeline guards must be OUR exception, not the
/// inner stream's. The cluster-3 closing run showed three cell-blind keys here
/// (ScrubbingStream.cs :233/:298 and EventScrubbingStream.cs :208): the existing fail-closed
/// cells assert only the exception TYPE, which the disposed inner also throws (with its own
/// ObjectName), or never reach the entry guard at all. Each expectation is the documented contract: the scrubbing
/// pipeline itself faults ObjectDisposedException naming itself before any inner touch.
/// </summary>
public sealed class CredProxScrubbingStreamGuardIdentityTests
{
    private const string Secret = "s3cr3t";

    /// <summary>Serves <paramref name="firstLimit"/> bytes then parks until Release.</summary>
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

                _open.Task.Wait();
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
    }

    [Fact]
    public async Task ScrubbingStream_DisposedBeforeRead_FaultsNamingItselfNotTheInner()
    {
        // ScrubbingStream.cs :233/:298 — with the guard's throw emptied, the loop falls
        // into the disposed MemoryStream, whose ObjectDisposedException names the MEMORY
        // STREAM. The pipeline must name itself.
        var inner = new MemoryStream(
            Encoding.UTF8.GetBytes("hello " + Secret + " world, this body is comfortably long"));
        var stream = new ScrubbingStream(inner, [Secret]);
        stream.Dispose();
        var ex = await Assert.ThrowsAsync<ObjectDisposedException>(
            () => stream.ReadAsync(new byte[16]).AsTask());
        Assert.Equal(nameof(ScrubbingStream), ex.ObjectName);
    }

    [Fact]
    public async Task ScrubbingStream_ParkedFillThenDispose_FaultsNamingItself()
    {
        // ScrubbingStream.cs :298 — the parked-fill scenario of the existing kill cell,
        // hardened from a type-only assert to the guard's identity: on the emptied throw
        // the released inner happily returns bytes and the read COMPLETES.
        var gated = new GatedFeedStream(Encoding.UTF8.GetBytes("xxx" + Secret + "-tail data"), 3);
        var stream = new ScrubbingStream(gated, [Secret]);
        var buf = new byte[512];
        var readTask = stream.ReadAsync(buf);
        await Task.Delay(100);
        Assert.False(readTask.IsCompleted);
        stream.Dispose();
        gated.Release();
        var ex = await Assert.ThrowsAsync<ObjectDisposedException>(() => readTask.AsTask());
        Assert.Equal(nameof(ScrubbingStream), ex.ObjectName);
    }

    [Fact]
    public async Task EventScrubbingStream_DisposedEmptyDestination_StillFaults()
    {
        // EventScrubbingStream.cs :208 — the entry guard runs BEFORE the empty-destination
        // shortcut: a disposed pipeline must fault even for a zero-length read. With the
        // guard's throw removed this call returns 0 silently.
        var inner = new MemoryStream("data"u8.ToArray());
        var stream = new EventScrubbingStream(inner, [Secret]);
        stream.Dispose();
        var ex = await Assert.ThrowsAsync<ObjectDisposedException>(
            () => stream.ReadAsync(Memory<byte>.Empty).AsTask());
        Assert.Equal(nameof(EventScrubbingStream), ex.ObjectName);
    }
}

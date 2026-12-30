using System.Buffers;
using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// A dispose that lands while a read is copying the live batch must not change what that
/// read returns: it finishes from a consistent cursor (never 0, which a caller takes as a
/// clean end of stream, and never a batch resent from offset 0), the next read throws
/// ObjectDisposedException, and every pooled buffer still goes back exactly once, cleared.
/// </summary>
public sealed class ScrubbingStreamDisposeMidCopyTests
{
    private const string Secret = "s3cr3t-token-0123456789abcdef";
    private const string Body = "data: {\"echo\":\"" + Secret + "\",\"n\":1}\n\n";

    public static TheoryData<bool> Streams => new() { false, true };

    [Theory]
    [MemberData(nameof(Streams))]
    public async Task Dispose_during_a_copy_lets_that_read_finish_and_fails_the_next(bool eventStream)
    {
        var pool = new CountingPool();
        var stream = Create(eventStream, pool);
        var expected = Encoding.UTF8.GetBytes(Body.Replace(Secret, "[redacted]", StringComparison.Ordinal));

        var first = new byte[4];
        Assert.Equal(4, await stream.ReadAsync(first));
        Assert.Equal(expected.AsSpan(0, 4).ToArray(), first);

        var disposed = false;
        stream.OutputCopyStarting = () =>
        {
            if (!disposed)
            {
                disposed = true;
                stream.Dispose();
            }
        };

        var second = new byte[4];
        var read = await stream.ReadAsync(second);

        Assert.True(disposed);
        Assert.Equal(4, read);
        Assert.Equal(expected.AsSpan(4, 4).ToArray(), second);
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => _ = await stream.ReadAsync(new byte[4]));
        pool.AssertEachReturnedOnceCleared();
    }

    [Theory]
    [MemberData(nameof(Streams))]
    public async Task Dispose_during_the_copy_that_drains_a_batch_returns_it_once(bool eventStream)
    {
        var pool = new CountingPool();
        var stream = Create(eventStream, pool);
        var expected = Encoding.UTF8.GetBytes(Body.Replace(Secret, "[redacted]", StringComparison.Ordinal));
        stream.OutputCopyStarting = stream.Dispose;

        var all = new byte[expected.Length + 16];
        var read = await stream.ReadAsync(all);

        // The destination outsizes any batch, so this copy drains it: the byte-stream
        // framing may hold a tail back for the next batch, never resend or drop the head.
        Assert.InRange(read, 1, expected.Length);
        Assert.Equal(expected.AsSpan(0, read).ToArray(), all.AsSpan(0, read).ToArray());
        await Assert.ThrowsAsync<ObjectDisposedException>(async () => _ = await stream.ReadAsync(new byte[4]));
        pool.AssertEachReturnedOnceCleared();
    }

    private static PooledScrubbingStream Create(bool eventStream, ArrayPool<byte> pool)
    {
        var inner = new MemoryStream(Encoding.UTF8.GetBytes(Body));
        return eventStream
            ? new EventScrubbingStream(inner, [Secret], pool)
            : new ScrubbingStream(inner, [Secret], pool: pool);
    }

    private sealed class CountingPool : ArrayPool<byte>
    {
        private readonly List<byte[]> _rented = [];
        private readonly Dictionary<byte[], int> _returns = new(ReferenceEqualityComparer.Instance);
        private int _uncleared;

        public override byte[] Rent(int minimumLength)
        {
            var array = new byte[Math.Max(minimumLength, 1)];
            lock (_rented)
            {
                _rented.Add(array);
            }

            return array;
        }

        public override void Return(byte[] array, bool clearArray = false)
        {
            lock (_rented)
            {
                _returns[array] = _returns.GetValueOrDefault(array) + 1;
                if (!clearArray)
                {
                    _uncleared++;
                }
            }
        }

        public void AssertEachReturnedOnceCleared()
        {
            lock (_rented)
            {
                Assert.NotEmpty(_rented);
                Assert.All(_rented, array => Assert.Equal(1, _returns.GetValueOrDefault(array)));
                Assert.Equal(_rented.Count, _returns.Count);
                Assert.Equal(0, _uncleared);
            }
        }
    }
}

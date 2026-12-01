using System.Buffers;
using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Mutation-triage kill cells for the escaped-scrubbing family of <see cref="SecretScrubber"/>:
/// the JSON-escape detector, the per-batch cap hold-back (R-3), the undecided-escape-tail and
/// high-surrogate chain guards, the surrogate-pair split protection, the UTF-8 encoder's
/// boundaries, and IsHex's digit classes. Each expectation is the documented contract of the
/// real code: a decoded secret is found only as the character it decodes to; a trailing partial
/// escape or a high surrogate awaiting its pair is withheld from a mid-window batch but NEVER
/// at end of stream; ConsumedThrough starts at the (capped) emit boundary — bytes up to it are
/// settled — and only a confirmed match past it consumes further; the escape detector accepts
/// exactly "\u" + four hex digits.
/// </summary>
public sealed class CredProxScrubberEscapeFamilyTests
{
    private static readonly byte[] Repl = "[redacted]"u8.ToArray(); // 10 bytes

    /// <summary>
    /// Direct call on the internal batch API with an instrumented byte pool. The returned
    /// batch array is deliberately NOT returned to the pool so the recorded return counts
    /// cover only what the scrubber itself returned (the view and any displaced batch).
    /// </summary>
    private static (string Text, int BatchLength, int ConsumedThrough, CountingPool Pool) ScrubEscaped(
        string pending, int emitLength, params string[] secrets)
    {
        var pool = new CountingPool();
        var (batch, batchLength, consumedThrough) = SecretScrubber.ScrubBatchEscaped(
            Encoding.UTF8.GetBytes(pending),
            emitLength,
            SecretScrubber.CompilePatterns(secrets),
            Repl,
            pool);
        return (Encoding.UTF8.GetString(batch, 0, batchLength), batchLength, consumedThrough, pool);
    }

    private sealed class CountingPool : ArrayPool<byte>
    {
        private readonly object _gate = new();
        public List<int> RentSizes { get; } = [];
        public int TotalReturns;
        public int ReturnsWithoutClear;

        public override byte[] Rent(int minimumByteSize)
        {
            lock (_gate)
            {
                RentSizes.Add(minimumByteSize);
            }

            return new byte[minimumByteSize];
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
            }
        }
    }

    [Fact]
    public void ContainsJsonEscape_AcceptsExactlyBackslashUFourHex()
    {
        Assert.False(SecretScrubber.ContainsJsonEscape("\\xABC0"u8));
        Assert.False(SecretScrubber.ContainsJsonEscape("ZuABCD"u8));
        Assert.False(SecretScrubber.ContainsJsonEscape("no escapes here"u8));
        Assert.True(SecretScrubber.ContainsJsonEscape("\\u0041"u8));
        Assert.True(SecretScrubber.ContainsJsonEscape("\\u00A9"u8));
        Assert.False(SecretScrubber.ContainsJsonEscape("\\u00g1"u8));
    }

    [Fact]
    public void CleanMidWindowBatch_EmitsEverythingExceptTheWithheldByte()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("ABCD!", 4, "s3cr3t");
        Assert.Equal("ABCD", text);
        Assert.Equal(4, batchLength);
        Assert.Equal(4, consumedThrough);
    }

    [Fact]
    public void WholeWindowIsPartialEscape_NothingIsEmitted()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\uD8", 3, "s3cr3t");
        Assert.Equal(string.Empty, text);
        Assert.Equal(0, batchLength);
        Assert.Equal(0, consumedThrough);
    }

    [Fact]
    public void SecretProperPrefixAtTheBoundary_IsHeldBack()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("Xs3cr3", 5, "s3cr3t");
        Assert.Equal("X", text);
        Assert.Equal(1, batchLength);
        Assert.Equal(1, consumedThrough);
    }

    [Fact]
    public void EmptyPatternSet_MidWindowBatchCompletes()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("XXabXX", 5);
        Assert.Equal("XXabX", text);
        Assert.Equal(5, batchLength);
        Assert.Equal(5, consumedThrough);
    }

    [Fact]
    public void WindowIsAStrictPrefixOfTheSecret_NothingIsEmitted()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("s3cr3", 4, "s3cr3t");
        Assert.Equal(string.Empty, text);
        Assert.Equal(0, batchLength);
        Assert.Equal(0, consumedThrough);
    }

    [Fact]
    public void CompleteMatchStartingBeforeTheBoundary_IsDecidedAndReplaced()
    {
        // The prefix scan does NOT hold a COMPLETE match back (it is decided), and the
        // walk replaces any match whose FIRST source byte lies before the boundary —
        // the whole span is consumed even past it (documented in ScrubBatchEscaped).
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("Xab", 2, "s3cr3t", "ab");
        Assert.Equal("X[redacted]", text);
        Assert.Equal(11, batchLength);
        Assert.Equal(3, consumedThrough);
    }

    [Fact]
    public void CleanWindowSuffix_IsNeverWithheldByThePrefixScan()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("abc", 2, "s3cr3t");
        Assert.Equal("ab", text);
        Assert.Equal(2, batchLength);
        Assert.Equal(2, consumedThrough);
    }

    [Fact]
    public void MatchStartingExactlyAtTheBoundary_IsNotReplaced()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("abXs3cr3t", 3, "s3cr3t");
        Assert.Equal("abX", text);
        Assert.Equal(3, batchLength);
        Assert.Equal(3, consumedThrough);
    }

    [Fact]
    public void MatchStartingJustBeforeTheBoundary_IsReplaced_WholeSpanConsumed()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("abXs3cr3t", 4, "s3cr3t");
        Assert.Equal("abX[redacted]", text);
        Assert.Equal(13, batchLength);
        Assert.Equal(9, consumedThrough);
    }

    [Fact]
    public void ViewWalkMidGrowth_RentsDoubledAndReturnsEveryDisplacedBufferCleared()
    {
        var (text, batchLength, consumedThrough, pool) = ScrubEscaped("zzabzzaby", 8, "ab");
        Assert.Equal("zz[redacted]zz[redacted]", text);
        Assert.Equal(24, batchLength);
        Assert.Equal(8, consumedThrough);
        Assert.Equal([9, 18, 36], pool.RentSizes);
        Assert.Equal(2, pool.TotalReturns);
        Assert.Equal(0, pool.ReturnsWithoutClear);
    }

    [Fact]
    public void TailGrowth_RentsExactlyWhatTheTailNeeds()
    {
        var (text, batchLength, consumedThrough, pool) = ScrubEscaped("abab123456", 10, "ab");
        Assert.Equal("[redacted][redacted]123456", text);
        Assert.Equal(26, batchLength);
        Assert.Equal(10, consumedThrough);
        Assert.Equal([10, 20, 26], pool.RentSizes);
        Assert.Equal(2, pool.TotalReturns);
        Assert.Equal(0, pool.ReturnsWithoutClear);
    }

    [Fact]
    public void HighSurrogateBeforeAPartialEscape_TheWholeChainIsHeld()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("AB\\uD800\\uD", 10, "s3cr3t");
        Assert.Equal("AB", text);
        Assert.Equal(2, batchLength);
        Assert.Equal(2, consumedThrough);
    }

    [Fact]
    public void HighSurrogateAtTheTopOfTheRange_TheWholeChainIsHeld()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("AB\\uDBFF\\uD", 10, "s3cr3t");
        Assert.Equal("AB", text);
        Assert.Equal(2, batchLength);
        Assert.Equal(2, consumedThrough);
    }

    [Fact]
    public void LowSurrogateBeforeAPartialEscape_TheEscapeIsDecided()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("AB\\uDFFF\\uD", 10, "s3cr3t");
        Assert.Equal("AB\\uDFFF", text);
        Assert.Equal(8, batchLength);
        Assert.Equal(8, consumedThrough);
    }

    [Fact]
    public void PlainEscapeBeforeAPartialEscape_TheEscapeIsDecided()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("AB\\u0041\\uD", 10, "s3cr3t");
        Assert.Equal("AB\\u0041", text);
        Assert.Equal(8, batchLength);
        Assert.Equal(8, consumedThrough);
    }

    [Fact]
    public void ChainShapeWithoutTheLeadingBackslash_IsNotChained()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("ABZuD800\\uD", 10, "s3cr3t");
        Assert.Equal("ABZuD800", text);
        Assert.Equal(8, batchLength);
        Assert.Equal(8, consumedThrough);
    }

    [Fact]
    public void CompleteEscapeAtTheEndOfAMidWindowBatch_IsStillEmitted()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("AB\\u0041", 7, "s3cr3t");
        Assert.Equal("AB\\u004", text);
        Assert.Equal(7, batchLength);
        Assert.Equal(7, consumedThrough);
    }

    [Fact]
    public void PartialEscapeAtTheEndOfAWindow_IsHeldExactly()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("AB\\u004", 6, "s3cr3t");
        Assert.Equal("AB", text);
        Assert.Equal(2, batchLength);
        Assert.Equal(2, consumedThrough);
    }

    [Fact]
    public void AtTrueEndOfStream_NothingIsWithheld()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("AB\\uD8", 6, "s3cr3t");
        Assert.Equal("AB\\uD8", text);
        Assert.Equal(6, batchLength);
        Assert.Equal(6, consumedThrough);
    }

    [Fact]
    public void TruncatedSecondEscapeAtPendingEnd_Completes_AndHoldsTheChain()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\uD800\\uDE0", 10, "s3cr3t");
        Assert.Equal(string.Empty, text);
        Assert.Equal(0, batchLength);
        Assert.Equal(0, consumedThrough);
    }

    [Fact]
    public void ValidSurrogatePair_DecodesToTheMatchedCharacter()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\uD83D\\uDE00tail", 15, "\U0001F600");
        Assert.Equal("[redacted]tai", text);
        Assert.Equal(13, batchLength);
        Assert.Equal(15, consumedThrough);
    }

    [Fact]
    public void HighSurrogateFollowedByANonLowEscape_PairingFails()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\uD83D\\u0041x", 12, "A");
        Assert.Equal("\\uD83D[redacted]", text);
        Assert.Equal(16, batchLength);
        Assert.Equal(12, consumedThrough);
    }

    [Fact]
    public void PlainEscape_DecodesToItsCharacter()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\u0041x", 2, "A");
        Assert.Equal("[redacted]", text);
        Assert.Equal(10, batchLength);
        Assert.Equal(6, consumedThrough);
    }

    [Fact]
    public void CodePointBoundary_U0080_EncodesTwoBytes()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\u007F\\u0080tail", 16, "");
        Assert.Equal("\\u007F[redacted]tail", text);
        Assert.Equal(20, batchLength);
        Assert.Equal(16, consumedThrough);
    }

    [Fact]
    public void CodePointBoundary_U0800_EncodesThreeBytes()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\u0080\\u0800x", 13, "ࠀ");
        Assert.Equal("\\u0080[redacted]x", text);
        Assert.Equal(17, batchLength);
        Assert.Equal(13, consumedThrough);
    }

    [Fact]
    public void CodePointBoundary_U10000_EncodesFourBytes()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\uD800\\uDC00z", 13, "\U00010000");
        Assert.Equal("[redacted]z", text);
        Assert.Equal(11, batchLength);
        Assert.Equal(13, consumedThrough);
    }

    [Fact]
    public void NonHexEscape_StaysLiteral_AndTheNextEscapeStillDecodes()
    {
        var (text, batchLength, consumedThrough, _) = ScrubEscaped("\\u00g1\\u0041", 12, "A");
        Assert.Equal("\\u00g1[redacted]", text);
        Assert.Equal(16, batchLength);
        Assert.Equal(12, consumedThrough);
    }
}

using System.Buffers;
using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Cluster S (M56 slice 1d): cells that decide the escaped-view DECODING rules through the
/// internal ScrubBatchEscaped seam. The decoded view is the MATCH surface — emitted literal
/// bytes are raw pending and the map ties every decoded byte back to its source span — so
/// each cell makes a secret matchable (or un-matchable) ONLY if the view decoded correctly.
/// Pre-declared against SecretScrubber.cs survivor
/// keys from the cluster-3 closing report: :155 detector pair, :238 loop bound (re-kill of
/// the previously-killed mutant), :321 undecided chain, :384 pair-range twins, :389 low-pair
/// range, :391 pair arithmetic, :400 non-surrogate twins. Expectations are the documented
/// contracts: exactly-backslash-u-four-hex, astral pairs = the real code point, lone
/// surrogates = literal text, ASCII escapes = the character.
/// </summary>
public sealed class CredProxSecretScrubberEscapeDecodeTests
{
    private static readonly byte[] Repl = "[redacted]"u8.ToArray(); // 10 bytes

    private static (string Text, int BatchLength, int ConsumedThrough) ScrubEscaped(
        string pending, int emitLength, params string[] secrets)
    {
        var (batch, batchLength, consumedThrough) = SecretScrubber.ScrubBatchEscaped(
            Encoding.UTF8.GetBytes(pending),
            emitLength,
            SecretScrubber.CompilePatterns(secrets),
            Repl,
            ArrayPool<byte>.Shared);
        return (Encoding.UTF8.GetString(batch, 0, batchLength), batchLength, consumedThrough);
    }

    [Fact]
    public void ContainsJsonEscape_RejectsWhenHexitMissingOutsideFirstPair()
    {
        // :155 — the surviving detector mutant ORs the FIRST hexit pair; an escape whose
        // second hexit is invalid but whose tail hexits are valid must still be rejected.
        Assert.False(SecretScrubber.ContainsJsonEscape("\\u0gAB"u8));
        Assert.False(SecretScrubber.ContainsJsonEscape("\\u0g12"u8));
        Assert.True(SecretScrubber.ContainsJsonEscape("\\u00AB"u8));
    }

    [Fact]
    public void CompleteHighSurrogateEscapeMidWindow_IsHeldByTheUndecidedChain()
    {
        // :321 — a trailing COMPLETE but unpaired high-surrogate escape is undecided: the
        // chain rule holds it back from the emit boundary. Without the chain its bytes
        // stream out mid-window.
        var (text, _, consumedThrough) = ScrubEscaped("ab\\uD83D", 4, "nothere");
        Assert.Equal("ab", text);
        Assert.Equal(2, consumedThrough);
    }

    [Fact]
    public void AsciiEscape_DecodesToTheCharacter_AndScrubbs()
    {
        // :400 — the secret exists only if \\u0041 decodes to 'A'. If the non-surrogate
        // write is skipped the view never spells the secret and nothing is removed.
        var (text, batchLength, consumedThrough) = ScrubEscaped("\\u0041", 6, "A");
        Assert.Equal("[redacted]", text);
        Assert.Equal(10, batchLength);
        Assert.Equal(6, consumedThrough);
    }

    [Fact]
    public void LoneHighSurrogate_KeepsItsLiteralEscapeTextScrubable()
    {
        // :400 — a lone high surrogate is NOT decoded: the escape stays literal, so the
        // literal text "D83D" is present on the match surface and scrubs. A mutant that
        // decodes it (CESU-style) removes "D83D" from the view and leaves the raw bytes.
        var (text, _, consumedThrough) = ScrubEscaped("\\uD83D", 6, "D83D");
        Assert.Equal("\\u[redacted]", text);
        Assert.Equal(6, consumedThrough);
    }

    [Fact]
    public void EscapedAsciiThenLoneLowSurrogate_PairOnlyOnRangeMatch()
    {
        // :384 — U+0041 must NOT pair with a following LOW-surrogate escape: 'A' scrubs,
        // the lone-low escape stays literal. A widened high range pairs them and the raw
        // bytes pass unscrubbed.
        var (text, _, consumedThrough) = ScrubEscaped("\\u0041\\uDC00", 12, "A");
        Assert.Equal("[redacted]\\uDC00", text);
        Assert.Equal(12, consumedThrough);
    }

    [Fact]
    public void HighSurrogateThenAsciiEscape_NoFalsePair()
    {
        // :389 — the low pair window is exactly DC00..DFFF: U+0041 is not a partner, the
        // high surrogate stays literal ("D800"-style text) and the 'A' secret scrubs from
        // its own escape's source span.
        var (text, _, consumedThrough) = ScrubEscaped("\\uD800\\u0041", 12, "A");
        Assert.Equal("\\uD800[redacted]", text);
        Assert.Equal(12, consumedThrough);
    }

    [Fact]
    public void ValidSurrogatePair_DecodesToRealAstralUtf8()
    {
        // :391 — U+D83D:U+DE00 must decode to the code point U+1F600: the astral secret
        // matches only with the exact pair arithmetic.
        var (text, batchLength, consumedThrough) = ScrubEscaped("\\uD83D\\uDE00", 12, "\U0001F600");
        Assert.Equal("[redacted]", text);
        Assert.Equal(10, batchLength);
        Assert.Equal(12, consumedThrough);
    }

    [Fact]
    public void SixteenByteWindow_NoFullEscape_CompletesTheWalk()
    {
        // :238 RE-KILL — the loop bound. A full-window emit over a 16-byte pending (the
        // int-map pool array is exactly pending.Length at a 16 bucket) must stop the walk
        // AT viewLength: stepping one past indexes the map out of bounds.
        Assert.Equal(16, ArrayPool<int>.Shared.Rent(16).Length); // the bucket assumption this cell pins
        var (text, _, consumedThrough) = ScrubEscaped("ab\\uD83Dcdefghij", 16, "nothere");
        Assert.Equal("ab\\uD83Dcdefghij", text);
        Assert.Equal(16, consumedThrough);
    }

    [Fact]
    public void SecretSplitByEscape_DecodesToTheMatchedSecret()
    {
        // :400 — "s" escaped, rest raw: the decoded view IS the secret and scrubs whole.
        var (text, batchLength, consumedThrough) = ScrubEscaped("\\u00733cr3t", 11, "s3cr3t");
        Assert.Equal("[redacted]", text);
        Assert.Equal(10, batchLength);
        Assert.Equal(11, consumedThrough);
    }

    [Fact]
    public void EscapedDigits_DecodeToCharacters_OnTheMatchSurface()
    {
        // :400 sanity pin — two escaped BMP digits spell "12" only when decoded.
        var (text, _, consumedThrough) = ScrubEscaped("\\u0031\\u0032", 12, "12");
        Assert.Equal("[redacted]", text);
        Assert.Equal(12, consumedThrough);
    }
    [Fact]
    public void PairHighBoundary_DbffHighDecodesWithLowPair()
    {
        // :384 — the high-pair range includes DBFF exactly: DBFF+DFFF must pair-decode
        // to U+10FFFF. A mutant tightening the upper member to '<' sends DBFF down the
        // lone-escape path and the astral secret no longer matches.
        var (text, batchLength, consumedThrough) = ScrubEscaped("\\uDBFF\\uDFFF", 12, "\U0010FFFF");
        Assert.Equal("[redacted]", text);
        Assert.Equal(10, batchLength);
        Assert.Equal(12, consumedThrough);
    }
    [Fact]
    public void PairLowBoundary_DfffLowDecodesWithHighPair()
    {
        // :389 — the low-pair range includes DFFF exactly: D800+DFFF must pair-decode
        // to U+103FF. A mutant tightening the low upper member to '<' un-pairs the
        // escape and the secret no longer matches.
        var (text, batchLength, consumedThrough) = ScrubEscaped("\\uD800\\uDFFF", 12, "\U000103FF");
        Assert.Equal("[redacted]", text);
        Assert.Equal(10, batchLength);
        Assert.Equal(12, consumedThrough);
    }
    [Fact]
    public void LoneHighBoundaryD800_KeepsItsLiteralEscapeTextScrubable()
    {
        // :400 — range START boundary: a lone D800 stays literal, so the text "D800"
        // is on the match surface. A mutant loosening the first member to '>' decodes
        // D800 as a code point and removes that text.
        var (text, _, consumedThrough) = ScrubEscaped("\\uD800", 6, "D800");
        Assert.Equal("\\u[redacted]", text);
        Assert.Equal(6, consumedThrough);
    }
    [Fact]
    public void LoneLowBoundaryDFFF_KeepsItsLiteralEscapeTextScrubable()
    {
        // :400 — range END boundary: a lone DFFF stays literal, so the text "DFFF" is
        // on the match surface. A mutant tightening the second member to '<' decodes
        // DFFF and removes that text.
        var (text, _, consumedThrough) = ScrubEscaped("\\uDFFF", 6, "DFFF");
        Assert.Equal("\\u[redacted]", text);
        Assert.Equal(6, consumedThrough);
    }
}

using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Pins every non-default HMAC algorithm and signature-encoding arm. Each expected
/// value is computed inside the test straight from the BCL primitives — the
/// <c>HMACSHA*</c> classes, <see cref="Convert.ToHexString(byte[])"/> and
/// <see cref="Convert.ToBase64String(byte[])"/> — never through CredProx code, so the
/// signer's switch arms are checked against an independent reference rather than
/// against themselves.
/// </summary>
public sealed class HmacSignerAlgorithmsTests
{
    private const string Key = "reference-key-42";
    private const string Canonical = "POST\n/v1/orders\nx=1\n1763268000\npayload-hash-part";

    public static TheoryData<HmacAlgorithm, HmacSignatureEncoding> AllCombos => new()
    {
        { HmacAlgorithm.SHA256, HmacSignatureEncoding.HexLower },
        { HmacAlgorithm.SHA256, HmacSignatureEncoding.HexUpper },
        { HmacAlgorithm.SHA256, HmacSignatureEncoding.Base64 },
        { HmacAlgorithm.SHA384, HmacSignatureEncoding.HexLower },
        { HmacAlgorithm.SHA384, HmacSignatureEncoding.HexUpper },
        { HmacAlgorithm.SHA384, HmacSignatureEncoding.Base64 },
        { HmacAlgorithm.SHA512, HmacSignatureEncoding.HexLower },
        { HmacAlgorithm.SHA512, HmacSignatureEncoding.HexUpper },
        { HmacAlgorithm.SHA512, HmacSignatureEncoding.Base64 },
    };

    private static string EncodeBcl(byte[] bytes, HmacSignatureEncoding encoding) => encoding switch
    {
        HmacSignatureEncoding.HexLower => Convert.ToHexString(bytes).ToLowerInvariant(),
        HmacSignatureEncoding.HexUpper => Convert.ToHexString(bytes),
        HmacSignatureEncoding.Base64 => Convert.ToBase64String(bytes),
        _ => throw new ArgumentOutOfRangeException(nameof(encoding)),
    };

    [Theory]
    [MemberData(nameof(AllCombos))]
    public void Sign_MatchesBclReference(HmacAlgorithm algorithm, HmacSignatureEncoding encoding)
    {
        var options = new HmacOptions { Algorithm = algorithm, Encoding = encoding };
        var data = Encoding.UTF8.GetBytes(Canonical);
        var keyBytes = Encoding.UTF8.GetBytes(Key);

        var raw = algorithm switch
        {
            HmacAlgorithm.SHA256 => HMACSHA256.HashData(keyBytes, data),
            HmacAlgorithm.SHA384 => HMACSHA384.HashData(keyBytes, data),
            HmacAlgorithm.SHA512 => HMACSHA512.HashData(keyBytes, data),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
        };

        var actual = HmacSigner.Sign(Canonical, Key, options);

        Assert.Equal(EncodeBcl(raw, encoding), actual);
        if (encoding == HmacSignatureEncoding.Base64)
        {
            Assert.Equal(raw, Convert.FromBase64String(actual));
        }
        else
        {
            Assert.Equal(raw.Length * 2, actual.Length);
            Assert.All(actual, c => Assert.True(char.IsDigit(c) || c is >= 'a' and <= 'f' || c is >= 'A' and <= 'F'));
            // The case of the letters is decided by the equality above (the reference is
            // built with the same case); here only the alphabet is pinned.
        }
    }

    // The bodyHash component runs the same algorithm switch (ConvertHash); swapping an
    // arm there changes the canonical string, not the signature, so it needs its own pin.
    [Theory]
    [MemberData(nameof(AllCombos))]
    public void BodyHashComponent_MatchesBclReference(HmacAlgorithm algorithm, HmacSignatureEncoding encoding)
    {
        var body = Encoding.UTF8.GetBytes("order-payload-42");
        var options = new HmacOptions { Algorithm = algorithm, Encoding = encoding, Separator = "|" };
        var request = new HttpRequestMessage(HttpMethod.Post, "https://vendor.example/v1/orders");

        var canonical = HmacSigner.BuildCanonicalString(
            [(HmacComponentKind.BodyHash, string.Empty)], request, body, options, DateTimeOffset.UnixEpoch);

        var rawHash = algorithm switch
        {
            HmacAlgorithm.SHA256 => SHA256.HashData(body),
            HmacAlgorithm.SHA384 => SHA384.HashData(body),
            HmacAlgorithm.SHA512 => SHA512.HashData(body),
            _ => throw new ArgumentOutOfRangeException(nameof(algorithm)),
        };

        Assert.Equal(EncodeBcl(rawHash, encoding), canonical);
    }

    [Fact]
    public void EmptySeparator_JoinsParts_AndSeparatorOnlyRefusesCarriers()
    {
        // 1c smalls D1 — kills the two 'options.Separator.Length >= 0' Equality mutants (:103 header
        // branch,:110 path/query branch): with an EMPTY separator every value contains "", so a
        // guard flipped to >= 0 refuses every canonical request instead of joining the parts
        // outright (string.Join("")). The empty separator is VALID config — the options validator
        // warns, it does not refuse — so a clean sign is the correct expectation. The "|" build is
        // the same request signed with a real boundary byte; the empty-separator result must be
        // exactly that string with the boundary bytes removed.
        var components = new (HmacComponentKind, string)[]
        {
            (HmacComponentKind.Method, string.Empty),
            (HmacComponentKind.Path, string.Empty),
            (HmacComponentKind.Query, string.Empty),
            (HmacComponentKind.Header, "X-Trace"),
            (HmacComponentKind.Timestamp, string.Empty),
            (HmacComponentKind.BodyHash, string.Empty),
        };
        var request = new HttpRequestMessage(HttpMethod.Post, "https://vendor.example/v1/orders?x=1");
        request.Headers.Add("X-Trace", "abc");
        var body = Encoding.UTF8.GetBytes("order-payload-42");

        var joined = HmacSigner.BuildCanonicalString(
            components, request, body, new HmacOptions { Separator = string.Empty }, DateTimeOffset.UnixEpoch);
        var bounded = HmacSigner.BuildCanonicalString(
            components, request, body, new HmacOptions { Separator = "|" }, DateTimeOffset.UnixEpoch);

        Assert.Equal(bounded.Replace("|", string.Empty, StringComparison.Ordinal), joined);
    }

    [Fact]
    public void QueryComponentCarryingSeparator_RefusedNamingQuery()
    {
        // 1c smalls D2 — kills the:111 Conditional arms on the path/query guard and:113 String:
        // the refusal must name QUERY, and the guard must fire for a carrier even when only one of
        // its two conjuncts holds it open.
        var request = new HttpRequestMessage(HttpMethod.Post, "https://vendor.example/v1/orders");

        var ex = Assert.Throws<HmacCanonicalAmbiguousException>(() => HmacSigner.BuildCanonicalString(
            [(HmacComponentKind.Query, string.Empty)], request, Array.Empty<byte>(),
            new HmacOptions { Separator = "|" }, DateTimeOffset.UnixEpoch, query: "x=1|y=2"));
        // Premise fixed at read: the Ambiguous factory wraps ("The HMAC canonical string is refused:
        // the {why}, so..."), so the naming is pinned as a fragment, with the OTHER arm's word
        // excluded — the decisive pair for the:112/:113 String mutants.
        Assert.Contains("query component carries the configured separator", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("path component", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void PathComponentCarryingSeparator_RefusedNamingPath()
    {
        // 1c smalls D2 — the path twin::112 String must say PATH, never the query or the generic
        // header wording.
        var request = new HttpRequestMessage(HttpMethod.Post, "https://vendor.example/v1/orders");

        var ex = Assert.Throws<HmacCanonicalAmbiguousException>(() => HmacSigner.BuildCanonicalString(
            [(HmacComponentKind.Path, string.Empty)], request, Array.Empty<byte>(),
            new HmacOptions { Separator = "|" }, DateTimeOffset.UnixEpoch, path: "/a|b"));
        Assert.Contains("path component carries the configured separator", ex.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("query component", ex.Message, StringComparison.Ordinal);
    }

    // An extension method is any HTTP token, and '|' is a token character: "GET|admin"
    // reaches the signer as the method and would shift the boundary like a path could.
    [Fact]
    public void MethodComponentCarryingSeparator_RefusedNamingMethod()
    {
        var request = new HttpRequestMessage(new HttpMethod("GET|admin"), "https://vendor.example/v1/orders");

        var ex = Assert.Throws<HmacCanonicalAmbiguousException>(() => HmacSigner.BuildCanonicalString(
            [(HmacComponentKind.Method, string.Empty), (HmacComponentKind.Path, string.Empty)], request,
            Array.Empty<byte>(), new HmacOptions { Separator = "|" }, DateTimeOffset.UnixEpoch, path: "/v1/orders"));
        Assert.Contains("method component carries the configured separator", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void PlainMethod_WithCustomSeparator_IsSigned()
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "https://vendor.example/v1/orders");

        var canonical = HmacSigner.BuildCanonicalString(
            [(HmacComponentKind.Method, string.Empty), (HmacComponentKind.Path, string.Empty)], request,
            Array.Empty<byte>(), new HmacOptions { Separator = "|" }, DateTimeOffset.UnixEpoch, path: "/v1/orders");
        Assert.Equal("POST|/v1/orders", canonical);
    }
}

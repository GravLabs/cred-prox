using System.Buffers;
using System.Text;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The escaped-view matcher must find every literal secret the plain matcher finds. A
/// short JSON escape such as <c>\n</c> routes a window through the view matcher; a
/// literal backslash right before a secret that starts with <c>n</c>, <c>t</c>, <c>"</c>
/// and the rest makes the view see an escape there, so the secret's first byte is no view
/// unit start. The raw window is still matched at every byte.
/// </summary>
public sealed class EscapedScrubRawMatchTests
{
    private static async Task<string> ScrubStreamAsync(string body, params string[] secrets)
    {
        await using var scrubbing = new ScrubbingStream(
            new MemoryStream(Encoding.UTF8.GetBytes(body)), secrets, escaping: EchoEscaping.Json);
        using var output = new MemoryStream();
        await scrubbing.CopyToAsync(output).ConfigureAwait(false);
        return Encoding.UTF8.GetString(output.ToArray());
    }

    private static string Scrub(bool escaped, string pending, params string[] secrets)
    {
        var bytes = Encoding.UTF8.GetBytes(pending);
        var patterns = SecretScrubber.CompilePatterns(secrets);
        var (batch, length, _, _) = escaped
            ? SecretScrubber.ScrubBatchEscaped(bytes, bytes.Length, patterns, SecretScrubber.Replacement, ArrayPool<byte>.Shared)
            : SecretScrubber.ScrubBatch(bytes, bytes.Length, patterns, SecretScrubber.Replacement, ArrayPool<byte>.Shared);
        var text = Encoding.UTF8.GetString(batch, 0, length);
        ArrayPool<byte>.Shared.Return(batch, clearArray: true);
        return text;
    }

    [Theory]
    [InlineData('n')]
    [InlineData('t')]
    [InlineData('b')]
    [InlineData('f')]
    [InlineData('r')]
    [InlineData('/')]
    [InlineData('"')]
    public async Task SecretRightAfterALiteralBackslash_IsRedacted(char first)
    {
        var secret = first + "SECRETVALUE123";
        var body = "{\"a\":\"x\\" + secret + "\"}";

        var scrubbed = await ScrubStreamAsync(body, secret);

        // `\/` and `\"` decode to the secret's own first character, so the decoded match
        // starts at the backslash and removes the whole escape; the others decode to a
        // control character and only the literal match, after the backslash, applies.
        var expected = first is '/' or '"'
            ? "{\"a\":\"x[redacted]\"}"
            : "{\"a\":\"x\\[redacted]\"}";
        Assert.DoesNotContain("SECRETVALUE123", scrubbed);
        Assert.Equal(expected, scrubbed);
    }

    [Fact]
    public async Task SecretSplitByAShortEscape_IsStillRedacted()
    {
        // The secret holds a real newline; the JSON body carries it as `\n`.
        var scrubbed = await ScrubStreamAsync("{\"a\":\"line1\\nline2\"}", "line1\nline2");

        Assert.Equal("{\"a\":\"[redacted]\"}", scrubbed);
    }

    [Fact]
    public void PrefixOverlap_LongestRawSecretWins_AsOnThePlainPath()
    {
        const string body = "x\\nSECRET123 tail";
        string[] secrets = ["nSEC", "nSECRET123"];

        var plain = Scrub(escaped: false, body, secrets);
        var escaped = Scrub(escaped: true, body, secrets);

        Assert.Equal("x\\[redacted] tail", plain);
        Assert.Equal(plain, escaped);
    }

    [Fact]
    public void PrefixOverlap_LongerDecodedSecretWinsOverShorterRawPrefix()
    {
        // At the same start the raw window spells only the short secret, the view spells
        // the long one: the longer match wins, so no tail of the long secret is emitted.
        var scrubbed = Scrub(escaped: true, "ab\\ncd!", "ab", "ab\ncd");

        Assert.Equal("[redacted]!", scrubbed);
    }

    [Fact]
    public void RandomBodies_EscapedPathNeverEmitsARawSecretThePlainPathRemoves()
    {
        const string alphabet = "\\nt\"/bfru0aSEC";
        string[] secrets = ["nSEC", "\"aS", "/Cu", "SECa", "tt"];
        var random = new Random(4242);
        var builder = new StringBuilder();
        for (var round = 0; round < 20000; round++)
        {
            builder.Clear();
            var length = random.Next(1, 24);
            for (var i = 0; i < length; i++)
            {
                builder.Append(alphabet[random.Next(alphabet.Length)]);
            }

            var body = builder.ToString();
            var plain = Scrub(escaped: false, body, secrets);
            var escaped = Scrub(escaped: true, body, secrets);
            foreach (var secret in secrets)
            {
                if (!plain.Contains(secret, StringComparison.Ordinal))
                {
                    Assert.False(
                        escaped.Contains(secret, StringComparison.Ordinal),
                        $"body {body} leaked {secret} on the escaped path: {escaped}");
                }
            }
        }
    }
}

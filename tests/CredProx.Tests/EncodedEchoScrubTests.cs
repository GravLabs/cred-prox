using System.Net.Http.Headers;
using System.Text;
using CredProx;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.AspNetCore.Http;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Echoes a vendor's encoder rewrote: HTML character references in HTML and XML bodies,
/// and JSON escapes inside <c>text/event-stream</c> events. A base64 key carries
/// <c>+</c>, <c>/</c> and <c>=</c>, which HTML encoders write as references.
/// </summary>
public sealed class EncodedEchoScrubTests
{
    private const string Secret = "tok+9f2a/4711=";

    private static async Task<string> ScrubAsync(string body, string mediaType)
    {
        var response = new HttpResponseMessage(System.Net.HttpStatusCode.OK) { Content = new StringContent(body) };
        response.Content.Headers.ContentType = MediaTypeHeaderValue.Parse(mediaType);
        var context = new DefaultHttpContext();
        var state = new CredProxRequestState(context, new HttpRequestMessage(HttpMethod.Get, "http://upstream/api"))
        {
            ProxyResponse = response,
        };
        context.Features.Set(state);
        CredProxInjectedSecrets.GetOrCreate(context).Register(Secret);

        await new ResponseScrubFeature(new CredProxScrubbingOptions(), NullLogger<ResponseScrubFeature>.Instance)
            .ApplyAsync(context, CancellationToken.None);
        return await response.Content.ReadAsStringAsync();
    }

    [Theory]
    [InlineData("tok&#x2B;9f2a&#x2F;4711&#x3D;")] // ASP.NET Core HtmlEncoder
    [InlineData("tok&#43;9f2a&#47;4711&#61;")] // Go html/template
    [InlineData("tok&plus;9f2a&sol;4711&equals;")]
    [InlineData("tok&#X2b;9f2a/4711&#0061;")]
    public async Task HtmlBody_EchoThroughCharacterReferences_Scrubbed(string echo)
    {
        var scrubbed = await ScrubAsync($"<p>Invalid key {echo}</p>", "text/html; charset=utf-8");

        Assert.Equal("<p>Invalid key [redacted]</p>", scrubbed);
    }

    [Theory]
    [InlineData("application/xml")]
    [InlineData("application/soap+xml")]
    [InlineData("application/xhtml+xml")]
    public async Task XmlBody_EchoThroughCharacterReferences_Scrubbed(string mediaType)
    {
        var scrubbed = await ScrubAsync("<e>tok&#43;9f2a&#47;4711&#61;</e>", mediaType);

        Assert.Equal("<e>[redacted]</e>", scrubbed);
    }

    [Fact]
    public async Task HtmlBody_ReferencesThatAreNotTheSecret_StayExact()
    {
        const string Body = "<a href=\"?a=1&amp;b=2\">&#x2B; &#xD800; &#0; &#x2B &bogus; &;</a>";

        Assert.Equal(Body, await ScrubAsync(Body, "text/html"));
    }

    [Fact]
    public async Task PlainTextBody_ReferencesAreNotDecoded()
    {
        // Character references mean nothing in text/plain, so the view stays off there.
        const string Body = "tok&#43;9f2a&#47;4711&#61;";

        Assert.Equal(Body, await ScrubAsync(Body, "text/plain"));
    }

    [Fact]
    public async Task EventStream_JsonEscapedEchoInsideAnEvent_Scrubbed()
    {
        var body = "data: {\"error\":\"bad key tok\\u002b9f2a\\/4711\\u003d\"}\n\ndata: [DONE]\n\n";

        var scrubbed = await ScrubAsync(body, "text/event-stream");

        Assert.Equal("data: {\"error\":\"bad key [redacted]\"}\n\ndata: [DONE]\n\n", scrubbed);
    }

    [Fact]
    public async Task HtmlStream_FedOneByteAtATime_ReferenceSplitAcrossReads_Scrubbed()
    {
        // A short secret has a hold-back shorter than a reference: the HTML floor must
        // keep a half-arrived reference back until it decides.
        const string Short = "a+b";
        var body = Encoding.UTF8.GetBytes("x a&#x2B;b y a&plus;b z");
        await using var scrubbing = new ScrubbingStream(new TrickleStream(body), [Short], EchoEscaping.Html);
        using var output = new MemoryStream();

        await scrubbing.CopyToAsync(output);

        Assert.Equal("x [redacted] y [redacted] z", Encoding.UTF8.GetString(output.ToArray()));
    }

    [Fact]
    public async Task HtmlStream_ReadBoundaryInsideTheLastReference_RawPrefixHeld()
    {
        // The secret's leading bytes are raw and its last character is the escaped
        // one; the read boundary falls inside that reference ("&#x3D" without its
        // ";"). The window then holds no COMPLETE reference, so the plain matcher
        // runs and the hold-back must cover the raw prefix PLUS the partial
        // reference — otherwise the prefix streams and the secret escapes in two
        // pieces.
        const string Short = "tok+9f2a/4711=";
        var body = Encoding.UTF8.GetBytes("x tok+9f2a/4711&#x3D; y");
        await using var scrubbing = new ScrubbingStream(new TrickleStream(body), [Short], EchoEscaping.Html);
        using var output = new MemoryStream();
        await scrubbing.CopyToAsync(output);
        Assert.Equal("x [redacted] y", Encoding.UTF8.GetString(output.ToArray()));
    }

    [Fact]
    public async Task JsonStream_ReadBoundaryInsideTheLastEscape_RawPrefixHeld()
    {
        // The same split in JSON: the window ends "...4711\u003" with the final
        // hexit unread, so ContainsJsonEscape does not fire and the plain matcher
        // runs; the hold-back must be the raw floor plus the five-byte partial
        // escape, not the larger of the two.
        const string Short = "tok+9f2a/4711=";
        var body = Encoding.UTF8.GetBytes("x tok+9f2a/4711\\u003d y");
        await using var scrubbing = new ScrubbingStream(new TrickleStream(body), [Short], EchoEscaping.Json);
        using var output = new MemoryStream();
        await scrubbing.CopyToAsync(output);
        Assert.Equal("x [redacted] y", Encoding.UTF8.GetString(output.ToArray()));
    }

    [Theory]
    [InlineData("text/html", "Html")]
    [InlineData("application/xml", "Html")]
    [InlineData("application/atom+xml", "Html")]
    [InlineData("application/json", "Json")]
    [InlineData("text/plain", "None")]
    [InlineData("text/csv", "None")]
    public void EchoEscapingOf_FollowsTheMediaType(string mediaType, string expected) =>
        Assert.Equal(expected, ResponseBodies.EchoEscapingOf(MediaTypeHeaderValue.Parse(mediaType)).ToString());

    /// <summary>Returns one byte per read, so every reference is split across reads.</summary>
    private sealed class TrickleStream(byte[] data) : Stream
    {
        private int _position;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_position >= data.Length || count == 0)
            {
                return 0;
            }

            buffer[offset] = data[_position++];
            return 1;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_position >= data.Length || buffer.Length == 0)
            {
                return ValueTask.FromResult(0);
            }

            buffer.Span[0] = data[_position++];
            return ValueTask.FromResult(1);
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}

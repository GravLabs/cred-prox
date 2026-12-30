using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// The response scrubber's refuse-or-forward decision for every class of body it cannot
/// inspect (no or non-text media type, unreadable charset, unsupported encoding, chained
/// encodings), in both <c>FailClosed</c> modes, with and without a body. Each cell pins
/// the whole observable outcome: status, every content header, body bytes, the refusal
/// marker, and every log line (level, message template and rendered text) across two
/// responses on one route, so the once-per-route dedupe is pinned too.
/// </summary>
public sealed class ScrubDecisionMatrixTests
{
    private const string Secret = "tok-9f2a-4711";

    private sealed class Capturing : ILogger<ResponseScrubFeature>
    {
        public List<string> Lines { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            var template = state is IReadOnlyList<KeyValuePair<string, object?>> values
                ? values.FirstOrDefault(v => v.Key == "{OriginalFormat}").Value as string
                : null;
            Lines.Add($"{logLevel} | {template} | {formatter(state, exception)}");
        }
    }

    public enum BodyShape
    {
        // A declared-length body carrying an echo of the injected secret.
        WithBody,

        // A HEAD request: bodiless by method, never probed.
        Head,

        // An unknown-length body with no bytes: bodiless only by the one-byte probe.
        EmptyUnknownLength,
    }

    private static HttpResponseMessage Response(string? contentType, string? contentEncoding, BodyShape shape)
    {
        var bytes = shape == BodyShape.EmptyUnknownLength ? [] : Encoding.UTF8.GetBytes($"k={Secret}");
        var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(bytes) };
        response.Content.Headers.ContentType = contentType is null ? null : MediaTypeHeaderValue.Parse(contentType);
        if (contentEncoding is not null)
        {
            response.Content.Headers.TryAddWithoutValidation("Content-Encoding", contentEncoding);
        }

        if (shape == BodyShape.EmptyUnknownLength)
        {
            response.Content.Headers.ContentLength = null;
        }

        return response;
    }

    private static async Task<string> ServeAsync(
        ResponseScrubFeature feature, string? contentType, string? contentEncoding, BodyShape shape)
    {
        var response = Response(contentType, contentEncoding, shape);
        var context = new DefaultHttpContext();
        context.Request.Method = shape == BodyShape.Head ? "HEAD" : "GET";
        var state = new CredProxRequestState(context, new HttpRequestMessage(HttpMethod.Get, "http://upstream/api"))
        {
            ProxyResponse = response,
        };
        context.Features.Set(state);
        CredProxInjectedSecrets.GetOrCreate(context).Register(Secret);

        await feature.ApplyAsync(context, CancellationToken.None);

        var content = response.Content;
        var body = Encoding.UTF8.GetString(await content.ReadAsByteArrayAsync());
        var headers = string.Join("; ", content.Headers
            .OrderBy(h => h.Key, StringComparer.Ordinal)
            .Select(h => $"{h.Key}={string.Join(",", h.Value)}"));
        return $"status={(int)response.StatusCode} refused={context.Features.Get<ScrubRefusalMarker>() is not null} "
            + $"headers=[{headers}] body={body}";
    }

    private static async Task<(string First, string Second, List<string> Log)> RunAsync(
        bool failClosed, string? contentType, string? contentEncoding, BodyShape shape)
    {
        var logger = new Capturing();
        var feature = new ResponseScrubFeature(
            new CredProxScrubbingOptions { Enabled = true, FailClosed = failClosed }, logger);
        var first = await ServeAsync(feature, contentType, contentEncoding, shape);
        var second = await ServeAsync(feature, contentType, contentEncoding, shape);
        Assert.Equal(first, second); // the decision never depends on what was logged before
        return (first, second, logger.Lines);
    }

    private const string Census =
        "{Message} This warning is logged once per route and shape; the class list is in the README's Security section.";

    private static string RefusedLine(string shape) =>
        "Warning | An upstream response was refused without inspection (class '{Shape}', route '{Route}'); the caller "
        + "received a credprox.response_uninspectable problem response instead of the body. | An upstream response was "
        + $"refused without inspection (class '{shape}', route '(unbound)'); the caller received a "
        + "credprox.response_uninspectable problem response instead of the body.";

    private static string CensusLine(string message) =>
        $"Warning | {Census} | {message} This warning is logged once per route and shape; the class list is in the "
        + "README's Security section.";

    // ---- no media type ----

    [Fact]
    public async Task NoMediaType_Off_ForwardsUntouched_WarnsOncePerRoute()
    {
        var (first, _, log) = await RunAsync(false, null, null, BodyShape.WithBody);
        Assert.Equal($"status=200 refused=False headers=[Content-Length=15] body=k={Secret}", first);
        Assert.Equal(
            [CensusLine("An upstream response carried no media type; its body cannot be inspected for echoed credentials and was forwarded untouched.")],
            log);
    }

    [Fact]
    public async Task NoMediaType_FailClosed_Refuses_EveryTime()
    {
        var (first, _, log) = await RunAsync(true, null, null, BodyShape.WithBody);
        Assert.StartsWith("status=502 refused=True headers=[Content-Length=", first);
        Assert.EndsWith("\"response_class\":\"no-media-type\"}}", first);
        Assert.Equal([RefusedLine("no media type"), RefusedLine("no media type")], log);
    }

    [Fact]
    public async Task NoMediaType_FailClosed_Bodiless_ForwardsAndWarns()
    {
        var (first, _, log) = await RunAsync(true, null, null, BodyShape.EmptyUnknownLength);
        Assert.Equal("status=200 refused=False headers=[] body=", first);
        Assert.Equal(
            [CensusLine("An upstream response carried no media type; its body cannot be inspected for echoed credentials and was forwarded untouched.")],
            log);
    }

    // ---- non-text media type ----

    [Fact]
    public async Task NonTextMedia_Off_ForwardsUntouched_WarnsOncePerRoute()
    {
        var (first, _, log) = await RunAsync(false, "application/octet-stream", null, BodyShape.WithBody);
        Assert.Equal(
            $"status=200 refused=False headers=[Content-Length=15; Content-Type=application/octet-stream] body=k={Secret}",
            first);
        Assert.Equal(
            [CensusLine("An upstream response used media type 'application/octet-stream'; its body cannot be inspected for echoed credentials and was forwarded untouched.")],
            log);
    }

    [Fact]
    public async Task NonTextMedia_FailClosed_Refuses_EveryTime()
    {
        var (first, _, log) = await RunAsync(true, "application/octet-stream", null, BodyShape.WithBody);
        Assert.EndsWith("\"response_class\":\"non-text-media-type\"}}", first);
        Assert.StartsWith("status=502 refused=True headers=[Content-Length=", first);
        Assert.Equal([RefusedLine("non-text media type"), RefusedLine("non-text media type")], log);
    }

    [Theory]
    [InlineData(BodyShape.Head)]
    [InlineData(BodyShape.EmptyUnknownLength)]
    public async Task NonTextMedia_FailClosed_Bodiless_ForwardsAndWarns(BodyShape shape)
    {
        var (first, _, log) = await RunAsync(true, "application/octet-stream", null, shape);
        Assert.StartsWith("status=200 refused=False headers=[", first);
        Assert.Equal(
            [CensusLine("An upstream response used media type 'application/octet-stream'; its body cannot be inspected for echoed credentials and was forwarded untouched.")],
            log);
    }

    // ---- unreadable charset ----

    private const string Utf16 = "text/plain; charset=utf-16";

    private const string CharsetSearched =
        "An upstream response declared charset 'utf-16', which the scrubber cannot read; its body was searched as-is "
        + "for echoed credentials, so an echo encoded in that charset would not be found.";

    private const string CharsetNoBody =
        "An upstream response declared charset 'utf-16', which the scrubber cannot read; no response body was present "
        + "to search for echoed credentials, so the response was forwarded untouched.";

    [Fact]
    public async Task UnreadableCharset_Off_SearchesAsIs_WarnsOncePerRoute()
    {
        var (first, _, log) = await RunAsync(false, Utf16, null, BodyShape.WithBody);
        Assert.Equal("status=200 refused=False headers=[Content-Type=text/plain; charset=utf-16] body=k=[redacted]", first);
        Assert.Equal(CensusLine(CharsetSearched), log[0]);
        Assert.Equal(3, log.Count); // the census line, then one scrub Debug line per response
        Assert.All(log.Skip(1), l => Assert.Equal(
            "Debug | The proxied response body passed the credential scrubber. | The proxied response body passed the credential scrubber.", l));
    }

    [Fact]
    public async Task UnreadableCharset_Off_Head_WarnsNoBody()
    {
        var (first, _, log) = await RunAsync(false, Utf16, null, BodyShape.Head);
        Assert.Equal($"status=200 refused=False headers=[Content-Length=15; Content-Type=text/plain; charset=utf-16] body=k={Secret}", first);
        Assert.Equal([CensusLine(CharsetNoBody)], log);
    }

    [Fact]
    public async Task UnreadableCharset_FailClosed_Refuses_EveryTime()
    {
        var (first, _, log) = await RunAsync(true, Utf16, null, BodyShape.WithBody);
        Assert.StartsWith("status=502 refused=True headers=[Content-Length=", first);
        Assert.EndsWith("\"response_class\":\"non-utf8-charset\"}}", first);
        Assert.Equal([RefusedLine("non-UTF-8 charset"), RefusedLine("non-UTF-8 charset")], log);
    }

    [Theory]
    [InlineData(BodyShape.Head)]
    [InlineData(BodyShape.EmptyUnknownLength)]
    public async Task UnreadableCharset_FailClosed_Bodiless_WarnsNoBody(BodyShape shape)
    {
        var (first, _, log) = await RunAsync(true, Utf16, null, shape);
        Assert.StartsWith("status=200 refused=False headers=[", first);
        Assert.Equal([CensusLine(CharsetNoBody)], log);
    }

    // ---- unsupported content encoding ----
    // The encoding warnings were once logged on every response; they now follow the
    // once-per-route rule of the other uninspectable classes (an intended change).

    private static string EncodingLine(string encoding) =>
        "Warning | The upstream response used content encoding '{Encoding}', which cannot be scrubbed; the body was "
        + $"forwarded untouched. | The upstream response used content encoding '{encoding}', which cannot be scrubbed; "
        + "the body was forwarded untouched.";

    [Fact]
    public async Task UnsupportedEncoding_Off_ForwardsUntouched_WarnsOncePerRoute()
    {
        var (first, _, log) = await RunAsync(false, "text/plain", "zstd", BodyShape.WithBody);
        Assert.Equal(
            $"status=200 refused=False headers=[Content-Encoding=zstd; Content-Length=15; Content-Type=text/plain] body=k={Secret}",
            first);
        Assert.Equal([EncodingLine("zstd")], log);
    }

    [Fact]
    public async Task UnsupportedEncoding_FailClosed_Refuses_EveryTime()
    {
        var (first, _, log) = await RunAsync(true, "text/plain", "zstd", BodyShape.WithBody);
        Assert.StartsWith("status=502 refused=True headers=[Content-Length=", first);
        Assert.EndsWith("\"response_class\":\"unknown-content-encoding\"}}", first);
        Assert.Equal([RefusedLine("unknown content encoding"), RefusedLine("unknown content encoding")], log);
    }

    [Theory]
    [InlineData(BodyShape.Head)]
    [InlineData(BodyShape.EmptyUnknownLength)]
    public async Task UnsupportedEncoding_FailClosed_Bodiless_ForwardsAndWarns(BodyShape shape)
    {
        var (first, _, log) = await RunAsync(true, "text/plain", "zstd", shape);
        Assert.StartsWith("status=200 refused=False headers=[Content-Encoding=zstd", first);
        Assert.Equal([EncodingLine("zstd")], log);
    }

    // ---- chained content encodings ----

    private static string ChainedLine(string encodings) =>
        "Warning | The upstream response chained content encodings ({Encodings}), which cannot be scrubbed; the body "
        + $"was forwarded untouched. | The upstream response chained content encodings ({encodings}), which cannot be "
        + "scrubbed; the body was forwarded untouched.";

    [Fact]
    public async Task ChainedEncoding_Off_ForwardsUntouched_WarnsOncePerRoute()
    {
        var (first, _, log) = await RunAsync(false, "text/plain", "gzip, br", BodyShape.WithBody);
        Assert.Equal(
            $"status=200 refused=False headers=[Content-Encoding=gzip,br; Content-Length=15; Content-Type=text/plain] body=k={Secret}",
            first);
        Assert.Equal([ChainedLine("gzip,br")], log);
    }

    [Fact]
    public async Task ChainedEncoding_FailClosed_Refuses_EveryTime()
    {
        var (first, _, log) = await RunAsync(true, "text/plain", "gzip, br", BodyShape.WithBody);
        Assert.StartsWith("status=502 refused=True headers=[Content-Length=", first);
        Assert.EndsWith("\"response_class\":\"chained-content-encoding\"}}", first);
        Assert.Equal([RefusedLine("chained content encodings"), RefusedLine("chained content encodings")], log);
    }

    [Theory]
    [InlineData(BodyShape.Head)]
    [InlineData(BodyShape.EmptyUnknownLength)]
    public async Task ChainedEncoding_FailClosed_Bodiless_ForwardsAndWarns(BodyShape shape)
    {
        var (first, _, log) = await RunAsync(true, "text/plain", "gzip, br", shape);
        Assert.StartsWith("status=200 refused=False headers=[Content-Encoding=gzip,br", first);
        Assert.Equal([ChainedLine("gzip,br")], log);
    }

    // ---- two classes on one response: the charset check comes first ----

    [Fact]
    public async Task UnreadableCharsetAndUnsupportedEncoding_Off_WarnsBoth_ForwardsUntouched()
    {
        var (first, _, log) = await RunAsync(false, Utf16, "zstd", BodyShape.WithBody);
        Assert.Equal(
            $"status=200 refused=False headers=[Content-Encoding=zstd; Content-Length=15; Content-Type=text/plain; charset=utf-16] body=k={Secret}",
            first);
        Assert.Equal([CensusLine(CharsetSearched), EncodingLine("zstd")], log);
    }

    [Fact]
    public async Task UnreadableCharsetAndUnsupportedEncoding_FailClosed_RefusesAsCharset()
    {
        var (first, _, log) = await RunAsync(true, Utf16, "zstd", BodyShape.WithBody);
        Assert.EndsWith("\"response_class\":\"non-utf8-charset\"}}", first);
        Assert.Equal([RefusedLine("non-UTF-8 charset"), RefusedLine("non-UTF-8 charset")], log);
    }

    [Fact]
    public async Task UnreadableCharsetAndUnsupportedEncoding_Off_Head_WarnsNoBodyOnly()
    {
        var (_, _, log) = await RunAsync(false, Utf16, "zstd", BodyShape.Head);
        Assert.Equal([CensusLine(CharsetNoBody)], log);
    }

    [Fact]
    public async Task NonTextMediaAndUnsupportedEncoding_Off_WarnsMediaOnly()
    {
        var (_, _, log) = await RunAsync(false, "application/octet-stream", "zstd", BodyShape.WithBody);
        Assert.Equal(
            [CensusLine("An upstream response used media type 'application/octet-stream'; its body cannot be inspected for echoed credentials and was forwarded untouched.")],
            log);
    }
}

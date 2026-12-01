using System.Linq;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// Mutation-triage kill cells for ResponseScrubFeature's refusal/passthrough WORDING and
/// the readable-charset census: the class label and the problem document's response_class
/// must agree per branch, the passthrough sentences must name what they name (media type,
/// charset, route), a refusal keeps the vendor's 4xx class and answers with a
/// problem+json; charset=utf-8 document, and every published readable charset must SCRUB
/// (never refuse) — a corrupted charset table or class string is exactly the kind of drift
/// that silently changes what callers get.
/// </summary>
public sealed class CredProxRsfRefusalClassKillTests
{
    private const string Secret = "tok-9f2a-4711";

    private sealed class Capturing : ILogger<ResponseScrubFeature>
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }

    private static ResponseScrubFeature Feature(bool failClosed, Capturing logger) =>
        new(new CredProxScrubbingOptions { Enabled = true, FailClosed = failClosed }, logger);

    private static DefaultHttpContext Ctx(
        HttpResponseMessage response,
        out CredProxInjectedSecrets registry,
        string method = "GET")
    {
        var context = new DefaultHttpContext();
        var state = new CredProxRequestState(context, new HttpRequestMessage(HttpMethod.Get, "http://upstream/api"));
        state.ProxyResponse = response;
        context.Features.Set(state);
        context.Request.Method = method;
        registry = CredProxInjectedSecrets.GetOrCreate(context);
        registry.Register(Secret);
        return context;
    }

    /// <summary>Reads the body as raw bytes decoded as UTF-8. ReadAsStringAsync would try to
    /// resolve a DECLARED charset through the BCL — a charset the byte matcher can read does
    /// not have to be a name this runtime's Encoding table knows, and reading must observe
    /// what the scrubber actually wrote, not re-encode it.</summary>
    private static async Task<string> BodyAsync(HttpResponseMessage response) =>
        Encoding.UTF8.GetString(await response.Content.ReadAsByteArrayAsync());

    /// <summary>The scrub path logs one Debug line ("passed the credential scrubber"); the
    /// kill cells below assert on operator-visible warnings, never on Debug noise.</summary>
    private static (LogLevel Level, string Message)[] Warnings(Capturing cap) =>
        cap.Entries.Where(e => e.Level >= LogLevel.Warning).ToArray();

    private static HttpResponseMessage Resp(
        string body,
        string? contentType,
        HttpStatusCode status = HttpStatusCode.OK,
        string? contentEncoding = null)
    {
        var response = new HttpResponseMessage(status) { Content = new StringContent(body) };
        response.Content.Headers.ContentType = contentType is null ? null : MediaTypeHeaderValue.Parse(contentType);
        if (contentEncoding is not null)
        {
            response.Content.Headers.TryAddWithoutValidation("Content-Encoding", contentEncoding);
        }

        return response;
    }

    [Fact]
    public async Task NoMediaType_FailClosed_WarnsClassAndBodiesSameClass()
    {
        var cap = new Capturing();
        var response = Resp($"k={Secret}", null);
        var context = Ctx(response, out _);
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        var warn = Assert.Single(cap.Entries).Message;
        Assert.Contains("class 'no media type'", warn);
        Assert.Contains("no-media-type", await BodyAsync(response));
        Assert.Equal(502, (int)response.StatusCode);
    }

    [Fact]
    public async Task NonTextMedia_FailClosed_WarnsClassAndBodiesSameClass()
    {
        var cap = new Capturing();
        var response = Resp("binary-ish body", "image/png");
        var context = Ctx(response, out _);
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        var warn = Assert.Single(cap.Entries).Message;
        Assert.Contains("class 'non-text media type'", warn);
        Assert.Contains("non-text-media-type", await BodyAsync(response));
    }

    [Fact]
    public async Task NoMediaType_FailClosedOff_WarnsNoMediaType_ForwardedUntouched()
    {
        var cap = new Capturing();
        var response = Resp($"k={Secret}", null);
        var context = Ctx(response, out _);
        await Feature(false, cap).ApplyAsync(context, CancellationToken.None);
        var warn = Assert.Single(cap.Entries).Message;
        Assert.Contains("no media type", warn);
        Assert.Contains("forwarded untouched", warn);
        Assert.Contains($"k={Secret}", await BodyAsync(response));
    }

    [Fact]
    public async Task NonTextMedia_FailClosedOff_NamesTheMedia()
    {
        var cap = new Capturing();
        var response = Resp("logo bytes", "image/png");
        var context = Ctx(response, out _);
        await Feature(false, cap).ApplyAsync(context, CancellationToken.None);
        Assert.Contains("used media type 'image/png'", Assert.Single(cap.Entries).Message);
    }

    [Fact]
    public async Task UnreadableCharset_FailClosed_RefusesNamingClassAndCode()
    {
        var cap = new Capturing();
        var response = Resp($"k={Secret}", "text/plain; charset=iso-8859-12");
        var context = Ctx(response, out _);
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        Assert.Contains("class 'non-UTF-8 charset'", Assert.Single(cap.Entries).Message);
        Assert.Contains("non-utf8-charset", await BodyAsync(response));
        Assert.Equal(502, (int)response.StatusCode);
    }

    [Fact]
    public async Task HeadWithUnreadableCharset_WarnsNoBodyAndNamesCharset()
    {
        var cap = new Capturing();
        var response = Resp("not sent for HEAD", "text/plain; charset=iso-8859-12");
        var context = Ctx(response, out _, method: "HEAD");
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        var warn = Assert.Single(Warnings(cap)).Message;
        Assert.Contains("charset 'iso-8859-12'", warn);
        Assert.Contains("no response body was present to search", warn);
        Assert.Contains("forwarded untouched", warn);
    }

    [Fact]
    public async Task UnreadableCharset_FailClosedOff_SearchesRaw_FullSentenceWithCensusTail()
    {
        var cap = new Capturing();
        var response = Resp($"k={Secret}", "text/plain; charset=iso-8859-12");
        var context = Ctx(response, out _);
        await Feature(false, cap).ApplyAsync(context, CancellationToken.None);
        var warn = Assert.Single(Warnings(cap)).Message;
        Assert.Contains("charset 'iso-8859-12'", warn);
        Assert.Contains("scrubber cannot read", warn);
        Assert.Contains("searched as-is", warn);
        Assert.Contains("would not be found", warn);
        Assert.Contains("logged once per route and shape", warn);
        Assert.Contains("README's Security section", warn);
        Assert.Contains("[redacted]", await BodyAsync(response));
    }

    [Fact]
    public async Task Zstd_FailClosed_WarnsClassAndBodiesCode()
    {
        var cap = new Capturing();
        var response = Resp("some text body", "text/plain", contentEncoding: "zstd");
        var context = Ctx(response, out _);
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        Assert.Contains("class 'unknown content encoding'", Assert.Single(cap.Entries).Message);
        Assert.Contains("unknown-content-encoding", await BodyAsync(response));
    }

    [Fact]
    public async Task ChainedEncodings_FailClosed_WarnsClassAndBodiesCode()
    {
        var cap = new Capturing();
        var response = Resp("some text body", "text/plain", contentEncoding: "gzip, br");
        var context = Ctx(response, out _);
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        Assert.Contains("class 'chained content encodings'", Assert.Single(cap.Entries).Message);
        Assert.Contains("chained-content-encoding", await BodyAsync(response));
    }

    [Fact]
    public async Task VendorStatus400_FailClosed_KeepsVendorStatus_AndRefusesBody()
    {
        // Uninspectable (no media type) so the refusal path runs: a vendor 4xx keeps its
        // own status — only a withheld SUCCESS becomes 502. The <400 test on the refusal
        // status differs from its mutant exactly at 400.
        var cap = new Capturing();
        var response = Resp($"error k={Secret}", null, HttpStatusCode.BadRequest);
        var context = Ctx(response, out _);
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        Assert.Equal(400, (int)response.StatusCode);
        var body = await BodyAsync(response);
        Assert.Contains("credprox.response_uninspectable", body);
        Assert.Contains("no-media-type", body);
    }

    [Fact]
    public async Task Refusal_ContentTypeIsExactlyProblemJsonUtf8()
    {
        var cap = new Capturing();
        var response = Resp($"k={Secret}", null);
        var context = Ctx(response, out _);
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        Assert.Equal("application/problem+json; charset=utf-8", response.Content.Headers.ContentType?.ToString());
    }

    [Fact]
    public async Task Refusal_WithoutRoute_NamesUnboundRoute()
    {
        var cap = new Capturing();
        var response = Resp($"k={Secret}", null);
        var context = Ctx(response, out _); // no Destination bound
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        var warn = Assert.Single(Warnings(cap)).Message;
        Assert.Contains("route '(unbound)'", warn);
        Assert.Contains("credprox.response_uninspectable problem response", warn);
    }

    [Fact]
    public async Task PassThroughWarning_CensusIsPerRoute_NotPerShapeAlone()
    {
        // The pass-through warning names no route in its text — the route lives in the
        // once-per-(route, shape) census key. So the observable contract: same route+shape
        // warns once; the same shape on a DIFFERENT route (here: unbound) warns again. If
        // the key's route collapsed to one constant, the second request would be silenced.
        var cap = new Capturing();
        var feature = Feature(false, cap);

        var first = Resp($"k={Secret}", null);
        var contextA = Ctx(first, out _); // Destination unbound
        await feature.ApplyAsync(contextA, CancellationToken.None);
        Assert.Single(Warnings(cap));

        var again = Resp($"k={Secret}", null);
        var contextAgain = Ctx(again, out _);
        await feature.ApplyAsync(contextAgain, CancellationToken.None);
        Assert.Single(Warnings(cap)); // deduped: same (unbound, "no media type")

        // Now a BOUND route with the same shape: the census key must differ.
        var other = Resp($"k={Secret}", null);
        var contextB = Ctx(other, out _);
        var state = contextB.Features.Get<CredProxRequestState>()!;
        state.Destination = new DestinationEntry("route-b", new DestinationDefinition(), null);
        await feature.ApplyAsync(contextB, CancellationToken.None);
        Assert.Equal(2, Warnings(cap).Length);
    }

    [Theory]
    [InlineData("utf-8")]
    [InlineData("utf8")]
    [InlineData("us-ascii")]
    [InlineData("ascii")]
    [InlineData("iso-8859-1")]
    [InlineData("iso-8859-2")]
    [InlineData("iso-8859-3")]
    [InlineData("iso-8859-4")]
    [InlineData("iso-8859-5")]
    [InlineData("iso-8859-6")]
    [InlineData("iso-8859-7")]
    [InlineData("iso-8859-8")]
    [InlineData("iso-8859-9")]
    [InlineData("iso-8859-10")]
    [InlineData("iso-8859-11")]
    [InlineData("iso-8859-13")]
    [InlineData("iso-8859-14")]
    [InlineData("iso-8859-15")]
    [InlineData("iso-8859-16")]
    [InlineData("windows-1250")]
    [InlineData("windows-1251")]
    [InlineData("windows-1252")]
    [InlineData("windows-1253")]
    [InlineData("windows-1254")]
    [InlineData("windows-1255")]
    [InlineData("windows-1256")]
    [InlineData("windows-1257")]
    [InlineData("windows-1258")]
    public async Task ReadableCharset_FailClosed_IsScrubbed_NotRefused_NoWarning(string charset)
    {
        // Every published readable name must SCRUB: an entry corrupted in the table stops
        // matching its own name and turns a 200 into a refusal.
        var cap = new Capturing();
        var response = Resp($"k={Secret}", $"text/plain; charset={charset}");
        var context = Ctx(response, out _);
        await Feature(true, cap).ApplyAsync(context, CancellationToken.None);
        Assert.Equal(200, (int)response.StatusCode);
        Assert.Equal($"k=[redacted]", await BodyAsync(response));
        Assert.Empty(Warnings(cap));
    }
}

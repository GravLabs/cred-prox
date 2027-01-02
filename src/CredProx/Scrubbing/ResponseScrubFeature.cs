using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// The built-in response secret scrubber: when the upstream reflects
/// a credential the pipeline injected — error pages echoing the request, echo endpoints
/// the caller must not see it. Runs at <see cref="Stage.ShapeResponse"/>; on by
/// default, opted out with <c>CredProx:Scrubbing:Enabled=false</c>. The scan engages
/// only when the request actually injected a value and the response is text-like, so
/// every other response passes through byte-identical.
/// </summary>
/// <remarks>
/// <para>
/// Headers: response headers and content headers are scrubbed for secret occurrences
/// (an echoed <c>Authorization</c>, a <c>Set-Cookie</c> carry). Body: text-like content
/// types stream through <see cref="ScrubbingStream"/>; gzip (and its <c>x-gzip</c> alias), deflate and br bodies of
/// eligible types are transparently decoded, scrubbed and forwarded decompressed
/// (<c>Content-Encoding</c> dropped) — a secret must not hide behind the encoding
/// header. An encoding this build cannot decode — <c>zstd</c> among them,.NET ships
/// no streaming decompressor for it — is logged once per route and forwarded untouched:
/// refusing exotic responses would break working traffic for a documented residue. The
/// residue is the vendor's choice, not the caller's: on a credentialed route
/// <see cref="ScrubbableResponseFeature"/> narrows the caller's <c>Accept-Encoding</c> and
/// <c>Accept-Charset</c> to what this feature reads and removes <c>Range</c>.
/// <c>CredProx:Scrubbing:FailClosed=true</c> inverts that stance for every class the
/// scrubber cannot inspect (non-text or missing media type, unknown or chained
/// encoding, a declared charset the byte matcher cannot read, error responses included): the
/// response is refused with a <c>credprox.response_uninspectable</c> problem
/// response — a refused 2xx/3xx answers <c>502</c>, a vendor 4xx/5xx keeps its
/// status, and a response with no body (empty, <c>HEAD</c>, a bodiless redirect) is
/// never refused. A refusal logs one warning that says the body was refused, naming
/// the class and the route; the once-per-route pass-through warnings stay exactly on
/// the paths that forward. The option requires <c>Enabled</c>; the combination with
/// scrubbing switched off is rejected at startup.
/// For JSON bodies and <c>text/event-stream</c> events the matcher also reads through
/// <c>\uXXXX</c> escapes (four hex digits, either case) and the short escapes, and for
/// HTML and XML bodies through character references (<c>&amp;#43;</c>,
/// <c>&amp;#x2B;</c>, <c>&amp;plus;</c>), replacing the original escaped bytes, so a
/// vendor's encoder cannot echo a credential past the scrubber.
/// </para>
/// <para>
/// Scrubbing can change the body length, so a scrubbed response's <c>Content-Length</c>
/// is dropped (the caller sees chunked framing). The matcher works on raw bytes — in a
/// readable ASCII-compatible charset a plain ASCII echo is caught, but non-ASCII
/// characters re-encoded in that charset, or any echo in a charset the matcher cannot
/// read, are a documented residue that carries the value through; with
/// <c>FailClosed</c> on, a response that <i>declares</i> a charset the matcher cannot
/// read is refused rather than forwarded. <c>text/event-stream</c> bodies scrub per event: events flow as they
/// complete, keeping streaming latency, and a secret split across an event boundary is
/// the framing's own documented residue. Values are never logged — the logs say that
/// scrubbing happened, never what it removed.
/// </para>
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class ResponseScrubFeature : IResponseFeature
{
    private readonly CredProxScrubbingOptions _options;
    private readonly ILogger<ResponseScrubFeature> _logger;

    // security finding: the classes of response the scrubber declines to open
    // are now operator-visible, once per route and shape — routes come from
    // configuration, so the key space is the operator's, not the vendor's.
    private readonly OnceGate _uninspectedWarned = new();

    /// <summary>Creates the feature.</summary>
    /// <param name="options">The scrubbing options (global enable flag).</param>
    /// <param name="logger">Logs scrub events (names outcomes, never values).</param>
    public ResponseScrubFeature(CredProxScrubbingOptions options, ILogger<ResponseScrubFeature> logger)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public Stage Stage => Stage.ShapeResponse;

    /// <inheritdoc />
    public async ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!_options.Enabled)
        {
            return;
        }

        if (context.Features.Get<CredProxRequestState>() is not ({ ProxyResponse: { } response } state))
        {
            return; // not the proxied-response moment (or no upstream response)
        }

        if (context.Features.Get<CredProxInjectedSecrets>() is not { HasAny: true } secrets)
        {
            return; // nothing was injected on this request — nothing to scrub
        }

        // Response headers scrub here. Trailer fields cannot — their values only
        // arrive with the last bytes of the body, so the trailer set is empty at
        // this moment. The response-trailers transform that CredProxTransformProvider
        // adds scrubs them, at YARP's final response step: after the values exist
        // before the caller's copy.
        var headerRedactions = ScrubHeaders(response.Headers, secrets.Values);
        if (response.Content is not null)
        {
            headerRedactions += ScrubHeaders(response.Content.Headers, secrets.Values);
        }

        if (headerRedactions > 0)
        {
            _logger.LogWarning(
                "The upstream response carried the request's injected credential in a response header; "
                + "the caller received a scrubbed copy.");
            var (route, credential) = Tags(context, secrets);
            CredProxDiagnostics.RecordRedaction(route, credential);
        }

        if (response.Content is { } content)
        {
            await ScrubBodyAsync(context, state, response, content, secrets.Values, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    // The bounded tags for a redaction: the route id and the credential's registry name
    // (never its value). Shared by the header, body and trailer counting sites.
    internal static (string Route, string Credential) Tags(HttpContext context, CredProxInjectedSecrets secrets)
    {
        var route = context.Features.Get<Yarp.ReverseProxy.Model.IReverseProxyFeature>()
            ?.Route?.Config?.RouteId ?? "none";
        var credential = secrets.Names.Count > 0 ? secrets.Names[0] : "unknown";
        return (route, credential);
    }

    private async Task ScrubBodyAsync(
        HttpContext context,
        CredProxRequestState state,
        HttpResponseMessage response,
        HttpContent content,
        IReadOnlyList<string> secrets,
        CancellationToken cancellationToken)
    {
        var textLike = ResponseBodies.IsTextLike(content.Headers.ContentType);
        if (textLike && content.Headers.ContentLength == 0)
        {
            // An empty body holds nothing to scrub, and this framing — a declared
            // zero length, while chunked never carries Content-Length — carries
            // no trailer block either.
            return;
        }

        Func<Stream, Stream>? decoder = null;
        var encoding = string.Empty;
        Uninspectable? first;
        Uninspectable? second = null;
        if (!textLike)
        {
            // Binary or unknown shape: nothing else about the body matters.
            first = content.Headers.ContentType is null ? Uninspectable.NoMediaType : Uninspectable.NonTextMediaType;
        }
        else
        {
            // The charset is judged before the encoding: an unreadable charset with a body
            // is still searched as-is when forwarded, so the encoding question follows it.
            // The scrubber asks its own charset question, deliberately different from
            // ResponseBodies.IsCharsetUtf8OrAscii: that predicate gates error normalisation,
            // where only utf-8/ascii round-trip as text, while this one asks whether the
            // raw-byte matcher can see an ASCII echo, which every single-byte
            // ASCII-compatible charset answers yes. Do not merge the predicates.
            first = IsCharsetReadable(content.Headers.ContentType) ? null : Uninspectable.UnreadableCharset;
            second = ResponseBodies.ResolveDecoding(content, out decoder, out encoding) switch
            {
                ResponseBodies.Decoding.Unsupported => Uninspectable.UnsupportedEncoding,
                ResponseBodies.Decoding.Chained => Uninspectable.ChainedEncodings,
                _ => null,
            };
        }

        if (first is { } firstKind
            && !await ForwardsToScrubberAsync(context, state, response, content, firstKind, encoding, cancellationToken)
                .ConfigureAwait(false))
        {
            return;
        }

        if (second is { } secondKind
            && !await ForwardsToScrubberAsync(context, state, response, content, secondKind, encoding, cancellationToken)
                .ConfigureAwait(false))
        {
            return;
        }

        var original = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        var decoded = decoder is null ? original : decoder(original);

        // Event-streams scrub per event so streaming latency survives: the
        // byte-stream hold-back would otherwise delay every event by the longest
        // secret's look-ahead.
        PooledScrubbingStream scrubbed = ResponseBodies.IsEventStream(content.Headers.ContentType)
            ? new EventScrubbingStream(decoded, secrets)
            : new ScrubbingStream(decoded, secrets, ResponseBodies.EchoEscapingOf(content.Headers.ContentType));

        // Body redactions are counted as the bytes stream, tagged by route and the
        // credential's name — never by value. The secrets feature (names and values)
        // is the per-request record, not the value list this method carries.
        var (redactionRoute, redactionCredential) = Tags(
            context, context.Features.Get<CredProxInjectedSecrets>()!);
        scrubbed.OnRedactions = count => CredProxDiagnostics.RecordRedaction(redactionRoute, redactionCredential);
        var replacement = new StreamContent(scrubbed);

        // Carry the content headers over — the old framing described bytes that no
        // longer exist on the wire, so drop it (unknown length → chunked).
        replacement.Headers.CopyHeadersFrom(content.Headers);

        replacement.Headers.ContentEncoding.Clear();
        replacement.Headers.ContentLength = null;

        response.Content = replacement;
        _logger.LogDebug("The proxied response body passed the credential scrubber.");
    }

    /// <summary>
    /// The one refuse-or-forward decision for a body the scrubber cannot fully inspect.
    /// With <c>FailClosed</c> a response with a body is refused, and the refusal decides
    /// before anything is logged, so a withheld body logs as refused, never as forwarded.
    /// Otherwise the response is forwarded with the class's warning, which says what
    /// really happens to the body. Returns whether the body still goes to the scrubber:
    /// only an unreadable charset with a body is searched as-is; every other forward is
    /// byte-identical and stops here.
    /// </summary>
    // Kept whole: the refuse-or-forward decision for every uninspectable class sits in one place, so the classes cannot drift apart.
    private async ValueTask<bool> ForwardsToScrubberAsync(
        HttpContext context,
        CredProxRequestState state,
        HttpResponseMessage response,
        HttpContent content,
        Uninspectable kind,
        string encoding,
        CancellationToken cancellationToken)
    {
        // With the option off nothing is probed: a HEAD response is bodiless by the rule
        // that it carries no body, so its warning states the absence without reading bytes.
        // With it on, the probe decides (a HEAD answers bodiless there too, unprobed).
        var bodiless = _options.FailClosed
            ? await IsBodylessAsync(context, response, cancellationToken).ConfigureAwait(false)
            : HttpMethods.IsHead(context.Request.Method);
        if (_options.FailClosed && !bodiless)
        {
            var (shape, responseClass) = kind switch
            {
                Uninspectable.NoMediaType => ("no media type", "no-media-type"),
                Uninspectable.NonTextMediaType => ("non-text media type", "non-text-media-type"),
                Uninspectable.UnreadableCharset => ("non-UTF-8 charset", "non-utf8-charset"),
                Uninspectable.UnsupportedEncoding => ("unknown content encoding", "unknown-content-encoding"),
                _ => ("chained content encodings", "chained-content-encoding"),
            };
            LogRefused(state, shape);
            RefuseUninspected(context, response, responseClass);
            return false;
        }

        switch (kind)
        {
            case Uninspectable.NoMediaType:
                WarnUninspected(state, "no media type",
                    "An upstream response carried no media type; its body cannot be inspected for "
                    + "echoed credentials and was forwarded untouched.");
                return false;
            case Uninspectable.NonTextMediaType:
                WarnUninspected(state, "non-text media type",
                    $"An upstream response used media type '{content.Headers.ContentType}'; its body cannot "
                    + "be inspected for echoed credentials and was forwarded untouched.");
                return false;
            case Uninspectable.UnreadableCharset when bodiless:
                // A bodiless response must not claim a search of a body that is not there,
                // and it carries its own dedupe shape so it cannot swallow the has-body
                // warning on the same route. Skipping the matcher also skips its framing
                // rewrite, so a declared Content-Length survives; response headers were
                // already scrubbed.
                WarnUninspected(state, "non-UTF-8 charset, no body",
                    $"An upstream response declared charset '{content.Headers.ContentType?.CharSet}', which the "
                    + "scrubber cannot read; no response body was present to search for echoed credentials, so "
                    + "the response was forwarded untouched.");
                return false;
            case Uninspectable.UnreadableCharset:
                // The body still goes to the raw-byte matcher, so the message states the
                // search and its limit rather than a pass-through.
                WarnUninspected(state, "non-UTF-8 charset",
                    $"An upstream response declared charset '{content.Headers.ContentType?.CharSet}', which the "
                    + "scrubber cannot read; its body was searched as-is for echoed credentials, so an echo "
                    + "encoded in that charset would not be found.");
                return true;
            case Uninspectable.UnsupportedEncoding:
                // Keyed by class and route only: the encoding name is the vendor's, so it
                // stays a log argument and never grows the dedupe key space.
                if (FirstUninspectedWarning(state, "unknown content encoding"))
                {
                    _logger.LogWarning(
                        "The upstream response used content encoding '{Encoding}', which cannot be "
                        + "scrubbed; the body was forwarded untouched.",
                        encoding);
                }

                return false;
            default:
                if (FirstUninspectedWarning(state, "chained content encodings"))
                {
                    _logger.LogWarning(
                        "The upstream response chained content encodings ({Encodings}), which cannot be "
                        + "scrubbed; the body was forwarded untouched.",
                        encoding);
                }

                return false;
        }
    }

    /// <summary>The classes of body the scrubber cannot fully inspect.</summary>
    private enum Uninspectable
    {
        NoMediaType,
        NonTextMediaType,
        UnreadableCharset,
        UnsupportedEncoding,
        ChainedEncodings,
    }

    /// <summary>
    /// finding: fail-closed mode (<c>CredProx:Scrubbing:FailClosed</c>). Replaces
    /// the uninspectable body with the refusal document. Honest status: a refused 2xx/3xx
    /// is answered 502 — CredProx never reports success for bytes it withheld — and a
    /// vendor 4xx/5xx keeps its status, the vendor's own error class staying visible.
    /// The document names the response class, never a value.
    /// </summary>
    private static void RefuseUninspected(HttpContext context, HttpResponseMessage response, string responseClass)
    {
        context.Features.Set(ScrubRefusalMarker.Shared);
        var vendorStatus = (int)response.StatusCode;
        var refusalStatus = vendorStatus < 400 ? HttpStatusCode.BadGateway : (HttpStatusCode)vendorStatus;
        response.StatusCode = refusalStatus;
        var document = CredProxProblemResponses.CreateProblemBytes(
            CredProxProblemResponses.ProxyErrorType,
            (int)refusalStatus,
            "The upstream response was withheld",
            new Dictionary<string, object?>
            {
                ["code"] = ProblemCodes.ResponseUninspectable,
                ["response_class"] = responseClass,
            });
        var replacement = new ByteArrayContent(document);
        replacement.Headers.ContentType = new MediaTypeHeaderValue("application/problem+json") { CharSet = "utf-8" };
        response.Content = replacement;
    }

    /// <summary>
    /// the refusal's only log line. The pass-through warning it
    /// replaces claimed the body "was forwarded untouched" — the opposite of what
    /// happened to a refused response. One warning per refusal (the once-per-route
    /// shape census is about forwards; a refusal is an event), naming the response
    /// class and the route, never a value.
    /// </summary>
    private void LogRefused(CredProxRequestState state, string shape)
    {
        var route = state.Destination?.Name ?? "(unbound)";
        _logger.LogWarning(
            "An upstream response was refused without inspection (class '{Shape}', route '{Route}'); "
            + "the caller received a credprox.response_uninspectable problem response instead of the body.",
            shape,
            route);
    }

    /// <summary>
    /// a response with no body is never refused — there is nothing to inspect.
    /// An empty <c>Content-Length</c> and a <c>HEAD</c> response are bodyless by
    /// definition; a bodiless redirect (and every other empty response) rides the same
    /// rule, which is what keeps redirects working with the option on. A chunked or
    /// unknown-length body is decided by whether any body byte arrives: one byte is read
    /// as the witness — zero bytes means bodyless, any byte means a body that could
    /// carry an echo. The probe byte is dropped, not replayed: it is read only on paths
    /// the refusal replaces outright or the forward leaves empty.
    /// </summary>
    private static async ValueTask<bool> IsBodylessAsync(
        HttpContext context,
        HttpResponseMessage response,
        CancellationToken cancellationToken)
    {
        if (HttpMethods.IsHead(context.Request.Method))
        {
            return true; // a HEAD response carries no body whatever its headers claim
        }

        var content = response.Content;
        if (content is null)
        {
            return true;
        }

        var length = content.Headers.ContentLength;
        if (length == 0)
        {
            return true;
        }

        if (length is not null)
        {
            return false; // the vendor claims bytes: there is something to inspect
        }

        try
        {
            var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            return await stream.ReadAsync(new byte[1], 0, 1, cancellationToken).ConfigureAwait(false) == 0;
        }
        catch (IOException)
        {
            return false; // a stream that cannot answer the probe is not "no body"
        }
    }

    /// <summary>
    /// The readable charsets: the EXACT published single-byte, ASCII-compatible
    /// names whose bodies the byte matcher can read.
    /// </summary>
    private static readonly string[] ReadableCharsets =
    [
        "utf-8", "utf8", "us-ascii", "ascii",
        "iso-8859-1", "iso-8859-2", "iso-8859-3", "iso-8859-4", "iso-8859-5",
        "iso-8859-6", "iso-8859-7", "iso-8859-8", "iso-8859-9", "iso-8859-10",
        "iso-8859-11", "iso-8859-13", "iso-8859-14", "iso-8859-15", "iso-8859-16",
        "windows-1250", "windows-1251", "windows-1252", "windows-1253",
        "windows-1254", "windows-1255", "windows-1256", "windows-1257",
        "windows-1258",
    ];

    /// <summary>
    /// Whether the scrubber's byte matcher can find an ASCII credential echo in a body
    /// declaring this charset: only the exact names in <see cref="ReadableCharsets"/>
    /// <c>utf-8</c>/<c>utf8</c>, <c>us-ascii</c>/<c>ascii</c>, <c>iso-8859-1</c>
    /// through <c>iso-8859-11</c> and <c>iso-8859-13</c> through <c>iso-8859-16</c>
    /// (there is no iso-8859-12: reserved and withdrawn, so its refusal is the
    /// permanent record), and <c>windows-1250</c> through <c>windows-1258</c>, the
    /// complete published set. Nothing else is readable: not prefix extensions of a
    /// family (<c>iso-8859-99</c>) and not alias spellings (<c>latin1</c>, <c>l1</c>
    /// <c>iso8859-1</c>, <c>cp1252</c>) — declare the canonical name. Deliberately not
    /// the error-normalisation predicate in ResponseBodies — that admits only utf-8 and
    /// ascii because it embeds the payload as text; this one asks a byte-matching
    /// question and stays wider while still refusing the utf-16/32 family, stateful
    /// names (iso-2022-*) and unknown names. Matching is by name: trimmed, with ONE
    /// pair of surrounding double quotes stripped (the RFC 9110 quoted form keeps its
    /// quotes through MediaTypeHeaderValue), case-insensitive. The gate reads the
    /// DECLARED charset, never the bytes: a response that misreports its charset is
    /// not detected. No name ever resolves a.NET Encoding, so a bogus name answers
    /// unreadable instead of throwing.
    /// </summary>
    private static bool IsCharsetReadable(MediaTypeHeaderValue? contentType)
    {
        var charset = contentType?.CharSet;
        if (string.IsNullOrWhiteSpace(charset))
        {
            return true; // no declared charset: the media-type default is readable text
        }

        return IsReadableCharsetName(charset);
    }

    /// <summary>
    /// Whether one charset name is in <see cref="ReadableCharsets"/>: trimmed, one pair of
    /// surrounding double quotes stripped, case-insensitive. The outbound
    /// <c>Accept-Charset</c> narrowing asks the same question, so the two cannot drift.
    /// </summary>
    internal static bool IsReadableCharsetName(string charset)
    {
        ArgumentNullException.ThrowIfNull(charset);

        var name = charset.Trim();
        if (name.Length >= 2 && name[0] == '"' && name[^1] == '"')
        {
            name = name[1..^1].Trim();
        }

        foreach (var readable in ReadableCharsets)
        {
            if (name.Equals(readable, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false; // unknown, stateful, alias, or prefixed-extension names are unreadable
    }

    // True the first time this shape is seen on this route. The shape is a fixed literal
    // without a NUL, so the joined key cannot collide.
    private bool FirstUninspectedWarning(CredProxRequestState state, string shape) =>
        _uninspectedWarned.First(shape + "\0" + (state.Destination?.Name ?? "(unbound)"));

    private void WarnUninspected(CredProxRequestState state, string shape, string message)
    {
        if (FirstUninspectedWarning(state, shape))
        {
            // Names the class of response, never the body and never a URL.
            _logger.LogWarning(
                "{Message} This warning is logged once per route and shape; the class list "
                + "is in the README's Security section.",
                message);
        }
    }

    /// <summary>
    /// Replaces every occurrence of every registered value in each header value with
    /// the redaction marker, rebuilding the header in place. Returns whether anything
    /// changed. Values are matched case-sensitively (credentials are case-sensitive).
    /// </summary>
    internal static int ScrubHeaders(HttpHeaders headers, IReadOnlyList<string> secrets)
    {
        ArgumentNullException.ThrowIfNull(headers);
        ArgumentNullException.ThrowIfNull(secrets);

        List<KeyValuePair<string, List<string>>>? changed = null;
        var redactions = 0;
        foreach (var (name, values) in headers)
        {
            var valueList = values as IList<string> ?? values.ToList();
            List<string>? replacements = null;
            for (var i = 0; i < valueList.Count; i++)
            {
                var value = valueList[i];
                if (value is not { Length: > 0 })
                {
                    continue;
                }

                var updated = ScrubValue(value, secrets);
                if (ReferenceEquals(updated, value))
                {
                    continue;
                }

                if (replacements is null)
                {
                    replacements = new List<string>(valueList.Count);
                    foreach (var original in valueList)
                    {
                        replacements.Add(original);
                    }
                }

                replacements[i] = updated;
                redactions++;
            }

            if (replacements is not null)
            {
                (changed ??= []).Add(new KeyValuePair<string, List<string>>(name, replacements));
            }
        }

        if (changed is null)
        {
            return 0;
        }

        foreach (var (name, replacements) in changed)
        {
            headers.Remove(name);
            foreach (var value in replacements)
            {
                headers.TryAddWithoutValidation(name, value);
            }
        }

        return redactions;
    }

    /// <summary>
    /// Replaces every occurrence of every registered value in each trailer value
    /// with the redaction marker, on the caller-facing trailer dictionary — the
    /// set YARP has just filled from the upstream trailer fields. Assignments
    /// replace values; nothing is added or removed, and no name disappears.
    /// Returns whether anything changed.
    /// </summary>
    internal static int ScrubTrailers(
        Microsoft.AspNetCore.Http.IHeaderDictionary trailers, IReadOnlyList<string> secrets)
    {
        ArgumentNullException.ThrowIfNull(trailers);
        ArgumentNullException.ThrowIfNull(secrets);

        List<KeyValuePair<string, string[]>>? changed = null;
        var redactions = 0;
        foreach (var (name, values) in trailers)
        {
            var valueArray = values.ToArray();
            string[]? replacements = null;
            for (var i = 0; i < valueArray.Length; i++)
            {
                var value = valueArray[i];
                if (value is not { Length: > 0 })
                {
                    continue;
                }

                var updated = ScrubValue(value, secrets);
                if (ReferenceEquals(updated, value))
                {
                    continue;
                }

                replacements ??= (string[])valueArray.Clone();
                replacements[i] = updated;
                redactions++;
            }

            if (replacements is not null)
            {
                (changed ??= []).Add(new KeyValuePair<string, string[]>(name, replacements));
            }
        }

        if (changed is null)
        {
            return 0;
        }

        foreach (var (name, replacements) in changed)
        {
            trailers[name] = replacements;
        }

        return redactions;
    }

    private static string ScrubValue(string value, IReadOnlyList<string> secrets)
    {
        foreach (var secret in secrets)
        {
            if (value.Contains(secret, StringComparison.Ordinal))
            {
                value = value.Replace(secret, AuditRedactor.Masked, StringComparison.Ordinal);
            }
        }

        return value;
    }

}

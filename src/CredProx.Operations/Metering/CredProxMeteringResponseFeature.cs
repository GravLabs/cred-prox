using System.Collections.Concurrent;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Yarp.ReverseProxy.Model;

namespace CredProx;

/// <summary>
/// The metering response-side leg: at <see cref="Stage.ShapeResponse"/>
/// before a single response byte reaches the caller — it optionally wraps the upstream
/// content with a byte-preserving usage peek (per-route opt-in by usage format
/// <see cref="CredProxMetering.UsageRouteMetadata"/>), installs the counting body as
/// <c>context.Response.Body</c>, and schedules the record for response completion
/// (<c>Response.OnCompleted</c>), which covers short-circuit and forwarded paths alike.
/// The scrubber is pinned ahead of it in the stage, so the peek only ever sees
/// already-scrubbed bytes.
/// </summary>
/// <remarks>
/// Tags resolve from public lookups only — the caller-identity feature, route metadata
/// the YARP route id, and the final status class.
/// Recording failure logs and changes nothing on the wire: the response completed before
/// it ran. A metering or reader fault before dispatch degrades to unmetered, never to a
/// refusal of the caller's response.
/// </remarks>
internal sealed class CredProxMeteringResponseFeature(
    IServiceProvider services,
    CredProxMeteringOptions options,
    ILogger<CredProxMeteringResponseFeature> logger) : IResponseFeature
{
    /// <summary>
    /// The metering reload walk: resolved here so arming the guard rides
    /// this singleton's construction — the startup validator enumerates response features
    /// at host start, and that is what puts the walk live before the app serves.
    /// </summary>
    internal CredProxMeteringReloadGuard ReloadGuard { get; } =
        services.GetRequiredService<CredProxMeteringReloadGuard>();

    /// <summary>
    /// Ceiling for <see cref="unmatchedFormats"/>: once this many distinct
    /// (route, format, media type) tuples have logged, no further line is emitted. The
    /// guard bounds the set against a hostile stream of distinct media types; a race at
    /// the boundary may let a few extra tuples in, which is still bounded.
    /// </summary>
    private const int UnmatchedFormatCap = 64;

    /// <summary>
    /// Tuples already reported by <see cref="LogUnmatchedFormat"/>. This feature is a
    /// per-host singleton (see <see cref="ReloadGuard"/>), so the dictionary is the right
    /// lifetime for "once per process": the no-reader diagnostic is a configuration
    /// property, not a per-response event.
    /// </summary>
    private readonly ConcurrentDictionary<string, byte> unmatchedFormats = new(StringComparer.Ordinal);
    /// <summary>
    /// Routes already warned about refused token reports. Same lifetime and
    /// reasoning as <see cref="unmatchedFormats"/>: this feature is a per-host singleton
    /// so the dictionary is the process the operator reads the warning in, and the bound
    /// is on LINES per route, not on per-response work.
    /// </summary>
    private readonly ConcurrentDictionary<string, byte> rejectedRoutes = new(StringComparer.Ordinal);

    // same once-per-route-per-process discipline as rejectedRoutes, for routes on
    // which a usage reader threw and metering degraded a response to unmetered.
    private readonly ConcurrentDictionary<string, byte> readFailedRoutes = new(StringComparer.Ordinal);

    // Routes already warned about an encoded response body the peek skipped.
    private readonly ConcurrentDictionary<string, byte> encodedRoutes = new(StringComparer.Ordinal);

    /// <inheritdoc />
    public async ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        var state = context.Features.Get<CredProxRequestState>();
        var response = state?.ProxyResponse;
        var metering = context.Features.Get<MeteringRequestState>();
        if (response is null || metering is null)
        {
            return; // no settled upstream response (short circuit)
        }

        // The feature re-runs once per attempt (it sits inside resilience), so the peek
        // is re-installed on every attempt and the winning response carries its usage;
        // the counting stream and its completion hook settle only on the first attempt.
        var firstSettle = metering.ResponseBytes is null;

        if (UsageFormat(context) is { } format && response.Content is { } content)
        {
            if (IsEncoded(content))
            {
                // The readers parse plain JSON or SSE text. With scrubbing on the
                // scrubber owns the body and the skip stands; with scrubbing off the
                // response reaches the caller as the vendor sent it, compressed, so
                // the peek decompresses a side copy for the reader and forwards the
                // wire bytes untouched. The request is still counted either way.
                var scrubbing = services.GetService<CredProxScrubbingOptions>();
                if (scrubbing?.Enabled == false && TryDecompression(content.Headers.ContentEncoding, out var decompress))
                {
                    await InstallDecodedPeekAsync(
                        context, format, content, response, metering, decompress, cancellationToken)
                        .ConfigureAwait(false);
                }
                else
                {
                    LogEncodedBody(context);
                }
            }
            else
            {
                await InstallPeekAsync(context, format, content, response, metering, cancellationToken).ConfigureAwait(false);
            }
        }

        if (!firstSettle)
        {
            return;
        }

        var counting = new CountingWriteStream(context.Response.Body);
        context.Response.Body = counting;
        metering.ResponseBytes = counting;
        context.Response.OnCompleted(() =>
        {
            try
            {
                Record(context, metering);
            }
            catch (Exception ex)
            {
                // The response is already complete; a metering failure reaches the log
                // never the caller's bytes.
                logger.LogWarning(ex, "CredProx metering could not record this request.");
            }

            return Task.CompletedTask;
        });
    }

    private async ValueTask InstallPeekAsync(
        HttpContext context,
        string format,
        HttpContent content,
        HttpResponseMessage response,
        MeteringRequestState metering,
        CancellationToken cancellationToken)
    {
        var mediaType = content.Headers.ContentType?.MediaType;
        var reader = SelectReader(format, mediaType, out var selectionThrew);
        if (reader is null)
        {
            // A selection that threw has already logged its own Warning naming the
            // failure — nobody was actually asked there, so the no-reader line about
            // the declined tuple would be noise. Only a declined selection logs it.
            if (!selectionThrew)
            {
                LogUnmatchedFormat(context, format, mediaType);
            }
        }
        else
        {
            try
            {
                var original = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
                var peeked = new UsagePeekStream(original, reader, options.MaxUsageParseBytes);
                var replacement = MeteringContent.Wrap(peeked, content.Headers);

                // The peek forwards every byte, so unlike the scrubber's replacement the
                // framing stays true: Content-Length (when the vendor sent one) describes
                // exactly the bytes that will flow.
                response.Content = replacement;
                metering.Usage = reader;
                metering.UsagePeek = peeked;
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // fold INFO-1: the fail-closed promise in full — a metering failure
                // can only lose token counts, never change the response. Same degrade
                // shape as SelectReader above; the response content was not yet replaced
                // so the caller keeps the upstream's bytes untouched (the forwarder still
                // owns them). A cancellation is the caller's own abort, not a metering
                // failure: it propagates.
                logger.LogWarning(ex, "CredProx usage peek could not be installed; the response is metered without token usage.");
            }
        }
    }

    // The first declared encoding the side copy can decode; anything else (br, zstd, an
    // unknown name) keeps the skip-and-warn shape, because the readers parse plain text.
    private static bool TryDecompression(
        ICollection<string> encodings,
        out Func<Stream, Stream> decompress)
    {
        foreach (var encoding in encodings)
        {
            switch (encoding?.Trim().ToLowerInvariant())
            {
                case "gzip":
                    decompress = source => new System.IO.Compression.GZipStream(
                        source, System.IO.Compression.CompressionMode.Decompress, leaveOpen: true);
                    return true;
                case "deflate":
                    decompress = source => new System.IO.Compression.DeflateStream(
                        source, System.IO.Compression.CompressionMode.Decompress, leaveOpen: true);
                    return true;
            }
        }

        decompress = null!;
        return false;
    }

    private async ValueTask InstallDecodedPeekAsync(
        HttpContext context,
        string format,
        HttpContent content,
        HttpResponseMessage response,
        MeteringRequestState metering,
        Func<Stream, Stream> decompress,
        CancellationToken cancellationToken)
    {
        var mediaType = content.Headers.ContentType?.MediaType;
        var reader = SelectReader(format, mediaType, out var selectionThrew);
        if (reader is null)
        {
            if (!selectionThrew)
            {
                LogUnmatchedFormat(context, format, mediaType);
            }
            return;
        }
        try
        {
            var original = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            var peeked = new DecodedPeekStream(original, decompress, reader, options.MaxUsageParseBytes);
            response.Content = MeteringContent.Wrap(peeked, content.Headers);
            metering.Usage = reader;
            metering.UsagePeek = peeked;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "CredProx usage peek could not be installed; the response is metered without token usage.");
        }
    }

    // Forwards the wire bytes to the caller and feeds the reader the decompressed
    // bytes of the same chunks, so the response framing stays true while the reader
    // sees plain text.
    private sealed class DecodedPeekStream : Stream
    {
        private readonly Stream _inner;
        private readonly Func<Stream, Stream> _decompress;
        private readonly IUsageReader _reader;
        private readonly long _parseBudget;
        private readonly MemoryStream _compressed = new();
        private readonly byte[] _buffer = new byte[8192];
        private long _fed;
        private bool _ended;
        private bool _feeding = true;

        /// <summary>Set once either reader-exception arm has caught: the response kept
        /// every byte, but metering degraded it to unmetered. Same discipline as
        /// UsagePeekStream.ReadFailed.</summary>
        internal bool ReadFailed { get; private set; }

        internal DecodedPeekStream(Stream inner, Func<Stream, Stream> decompress, IUsageReader reader, long parseBudget)
        {
            _inner = inner;
            _decompress = decompress;
            _reader = reader;
            _parseBudget = parseBudget;
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get; set; }
        public override void Flush() => _inner.Flush();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) =>
            ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (read > 0)
            {
                Feed(buffer.Span[..read]);
            }
            else if (!_ended)
            {
                _ended = true;
                Finish();
            }
            return read;
        }

        private void Feed(ReadOnlySpan<byte> compressed)
        {
            if (!_feeding)
            {
                return;
            }

            var room = _parseBudget - _compressed.Length;
            if (room > 0)
            {
                _compressed.Write(compressed[..(int)Math.Min(compressed.Length, room)]);
            }
            if (_compressed.Length >= _parseBudget)
            {
                // Past the window: no further chunks are parsed, whatever the reader
                // holds so far stays as it is.
                _feeding = false;
            }

            Redecompress();
        }

        // Re-decompresses the whole accumulated buffer from byte zero and feeds the
        // reader only the suffix past what it has already seen, so a member split
        // across chunks parses whole. The already-fed prefix is skipped on every
        // pass: feeding it again would hand the reader duplicate bytes and lose the
        // usage at some chunk boundaries. A partial pass ends with an
        // incomplete-stream error, which is expected mid-body: the next chunk
        // completes it.
        private void Redecompress()
        {
            _compressed.Position = 0;
            var toSkip = _fed;
            try
            {
                using var decompressed = _decompress(_compressed);
                while (_feeding && _fed < _parseBudget)
                {
                    var read = decompressed.Read(_buffer, 0, _buffer.Length);
                    if (read <= 0)
                    {
                        break;
                    }
                    if (toSkip > 0)
                    {
                        var drop = (int)Math.Min(toSkip, read);
                        toSkip -= drop;
                        if (drop == read)
                        {
                            continue; // still inside the already-fed prefix
                        }
                        Observe(_buffer.AsSpan(drop, read - drop), complete: false, feedArm: true);
                        _fed += read - drop;
                        continue;
                    }
                    if (_fed + read > _parseBudget)
                    {
                        read = (int)(_parseBudget - _fed); // truncated at the window edge
                    }
                    Observe(_buffer.AsSpan(0, read), complete: false, feedArm: true);
                    _fed += read;
                }
            }
            catch (EndOfStreamException)
            {
                // The member is incomplete in the buffer so far; the next chunk (or the
                // end of the body) completes it.
            }
            catch (Exception)
            {
                FailFeedArm();
            }
        }

        private void Finish()
        {
            Redecompress();
            Observe([], complete: true, feedArm: false);
        }

        private void Observe(ReadOnlySpan<byte> chunk, bool complete, bool feedArm)
        {
            try
            {
                _reader.Observe(chunk, complete);
            }
            catch (Exception)
            {
                // Same swallow as UsagePeekStream: the caller's bytes are untouched, the
                // failure is counted and flagged for the route's once-per-route warning.
                if (feedArm)
                {
                    FailFeedArm();
                }
                else
                {
                    ReadFailed = true;
                    MeteringDiagnostics.ReadFailures.Add(1, new KeyValuePair<string, object?>(
                        MeteringDiagnostics.RejectedReasonTag, MeteringDiagnostics.CompleteArmReason));
                }
            }
        }

        private void FailFeedArm()
        {
            _feeding = false;
            ReadFailed = true;
            MeteringDiagnostics.ReadFailures.Add(1, new KeyValuePair<string, object?>(
                MeteringDiagnostics.RejectedReasonTag, MeteringDiagnostics.FeedArmReason));
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && !_ended)
            {
                _ended = true;
                Finish();
            }
            base.Dispose(disposing);
        }
    }

    // Any Content-Encoding other than identity means the bytes on the wire are not the
    // text a usage reader parses.
    private static bool IsEncoded(HttpContent content)
    {
        // The typed ContentEncoding collection is created on first access; checking the raw
        // store first keeps the common no-encoding response allocation-free.
        if (!content.Headers.NonValidated.Contains("Content-Encoding"))
        {
            return false;
        }

        foreach (var encoding in content.Headers.ContentEncoding)
        {
            if (!string.IsNullOrWhiteSpace(encoding)
                && !encoding.Trim().Equals("identity", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    // Same once-per-route-per-process discipline as the other route warnings: an encoded
    // body is a property of the route's upstream and the pipeline in front of metering,
    // not of one response.
    private void LogEncodedBody(HttpContext context)
    {
        var route = context.Features.Get<IReverseProxyFeature>()?.Route?.Config?.RouteId
            ?? MeteringDiagnostics.Unknown;
        if (encodedRoutes.TryAdd(route, 0))
        {
            logger.LogWarning(
                "CredProx metering on route '{Route}' received a response with a Content-Encoding; token usage is not read from encoded bodies, so these requests are counted without token usage. One line per route per process.",
                route);
        }
    }

    private void Record(HttpContext context, MeteringRequestState metering)
    {
        var caller = context.Features.Get<CallerIdentity>()?.CallerId ?? MeteringDiagnostics.AnonymousCaller;
        string? credential = null;
        string? destination = null;
        if (CredProxMetadata.GetRouteMetadata(context) is { } metadata)
        {
            metadata.TryGetValue(CredProxMetadata.Credential, out credential);
            metadata.TryGetValue(CredProxMetadata.Destination, out destination);
        }

        credential ??= MeteringDiagnostics.Unknown;
        destination ??= MeteringDiagnostics.Unknown;
        var route = context.Features.Get<IReverseProxyFeature>()?.Route?.Config?.RouteId
            ?? MeteringDiagnostics.Unknown;
        var statusClass = MeteringDiagnostics.StatusClass(context.Response.StatusCode);

        KeyValuePair<string, object?>[] tags =
        [
            new(MeteringDiagnostics.CallerTag, caller),
            new(MeteringDiagnostics.CredentialTag, credential),
            new(MeteringDiagnostics.DestinationTag, destination),
            new(MeteringDiagnostics.RouteTag, route),
            new(MeteringDiagnostics.StatusClassTag, statusClass),
        ];

        MeteringDiagnostics.Requests.Add(1, tags);
        if (metering.RequestBytes is { } requestBytes)
        {
            MeteringDiagnostics.RequestBytes.Record(requestBytes.BytesRead, tags);
        }

        if (metering.ResponseBytes is { } responseBytes)
        {
            MeteringDiagnostics.ResponseBytes.Record(responseBytes.BytesWritten, tags);
        }

        if (metering.Usage is { } usage && (usage.InputTokens.HasValue || usage.OutputTokens.HasValue))
        {
            KeyValuePair<string, object?>[] usageTags =
            [
                new(MeteringDiagnostics.CallerTag, caller),
                new(MeteringDiagnostics.CredentialTag, credential),
                new(MeteringDiagnostics.DestinationTag, destination),
                new(MeteringDiagnostics.RouteTag, route),
            ];

            if (usage.InputTokens is { } input)
            {
                MeteringDiagnostics.InputTokens.Add(input, usageTags);
            }

            if (usage.OutputTokens is { } output)
            {
                MeteringDiagnostics.OutputTokens.Add(output, usageTags);
            }
        }
        // refused reports are invisible in the token counters by design (a
        // refusal looks exactly like "not reported"), so the operator learns about them
        // from the counter and, once per route, from this line. The response itself was
        // already delivered untouched; this only names what metering refused to believe.
        if (metering.Usage is { RejectedReportedFields: > 0 } && rejectedRoutes.TryAdd(route, 0))
        {
            logger.LogWarning(
                "CredProx metering on route '{Route}' refused at least one token report above CredProx:Metering:MaxReportedTokensPerField; refused reports are counted in credprox.usage.rejected_reports and never metered or clamped. One line per route per process.",
                route);
        }

        // a swallowed reader exception is, on the wire, indistinguishable from a
        // provider that reported nothing — which is the right fail-open. The operator learns
        // the difference from the counter and, once per route, from this line.
        if (metering.UsagePeek is (UsagePeekStream { ReadFailed: true } or DecodedPeekStream { ReadFailed: true })
            && readFailedRoutes.TryAdd(route, 0))
        {
            logger.LogWarning(
                "CredProx metering on route '{Route}' hit a usage-reader failure; the response kept its bytes and lost only token metering, counted in credprox.usage.read_failures (tag credprox.reason: feed, complete). One line per route per process.",
                route);
        }
    }

    // The route's usage format name: presence of a value opts the route
    // in; the value names the reader family. A value that names no registered format is
    // refused at config load by CredProxUsageFormatConfigValidator — here, the per-request
    // path, an unservable value simply selects no reader and the response stays metered
    // without token usage, never refused.
    private static string? UsageFormat(HttpContext context) =>
        CredProxMetadata.GetRouteMetadata(context) is { } metadata
        && metadata.TryGetValue(CredProxMetering.UsageRouteMetadata, out var value)
        && !string.IsNullOrEmpty(value) ? value : null;

    private IUsageReader? SelectReader(string format, string? mediaType, out bool threw)
    {
        threw = false;
        try
        {
            // Transient registrations: each resolve is a fresh reader for this response.
            // Format first (ordinal, case-insensitive), then media type — a reader for a
            // different vendor's body shape is never considered, whatever media type the
            // response carries.
            foreach (var reader in services.GetServices<IUsageReader>())
            {
                if (string.Equals(reader.Format, format, StringComparison.OrdinalIgnoreCase)
                    && reader.CanRead(mediaType))
                {
                    return reader;
                }
            }
        }
        catch (Exception ex)
        {
            // A host reader that cannot be constructed or cannot answer selection never
            // holds the response hostage: the response is metered without token usage.
            threw = true;
            logger.LogWarning(ex, "CredProx usage-reader selection failed; the response is metered without token usage.");
        }

        return null;
    }

    /// <summary>
    /// The no-reader diagnostic: the per-request degrade to "metered without token usage"
    /// is silent by design, but a route that can never find a reader (the format names a
    /// family whose readers all decline this media type) is a configuration fact an
    /// operator should be able to see. At most ONE Debug line per (route, format, media
    /// type) tuple per process — the bound is on LINES, not on per-response work: the
    /// early return keeps the matched path allocation-free, an unmatched response with
    /// Debug on pays a key build and a set lookup even after its tuple logged, and past
    /// <see cref="UnmatchedFormatCap"/> distinct tuples only that lookup remains. The
    /// response itself is untouched either way.
    /// </summary>
    private void LogUnmatchedFormat(HttpContext context, string format, string? mediaType)
    {
        if (!logger.IsEnabled(LogLevel.Debug))
        {
            return;
        }

        if (unmatchedFormats.Count >= UnmatchedFormatCap)
        {
            return;
        }

        var route = context.Features.Get<IReverseProxyFeature>()?.Route?.Config?.RouteId
            ?? MeteringDiagnostics.Unknown;
        if (unmatchedFormats.TryAdd(route + "\n" + format + "\n" + (mediaType ?? string.Empty), 0))
        {
            logger.LogDebug(
                "CredProx route {Route} names usage format {Format} but no registered reader accepts the response media type {MediaType}; the response stays metered without token usage.",
                route, format, mediaType ?? "(none)");
        }
    }
}

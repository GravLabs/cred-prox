using System.Diagnostics.CodeAnalysis;
using System.IO;
using System.Net.Http;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Yarp.ReverseProxy.Model;

namespace CredProx;

/// <summary>
/// The per-request CredProx state, set on the <see cref="HttpContext"/> by the CredProx
/// transform before the request pipeline runs. It gives <see cref="Abstractions.IRequestFeature"/>
/// implementations — whose contract is the inbound <see cref="HttpContext"/> —
/// access to the outbound <see cref="HttpRequestMessage"/> they shape, and it is the
/// short-circuit point: a feature that calls <see cref="AbortAsync(int, string, string, TimeSpan?)"/>
/// stops the pipeline and YARP skips the forward (the response is set, which the
/// forwarder honors).
/// </summary>
/// <remarks>
/// Written by the core transform provider; read by features (built-in and plugin).
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class CredProxRequestState
{
    internal CredProxRequestState(
        HttpContext httpContext,
        HttpRequestMessage proxyRequest,
        bool forwarderBodyShape = false)
    {
        HttpContext = httpContext;
        ProxyRequest = proxyRequest;
        _forwarderBodyShape = forwarderBodyShape;
    }

    // How a feature that has fully read the request body hands the measured bytes to
    // the outbound pipeline (see MeasureOutgoingBodyAsync). The core sets the shape
    // when it builds the state: on the forwarder the copy configures the inbound
    // request the forwarder pumps at send time (replacing the forwarded Content after
    // the transforms is refused); hosts built without it keep the replace-the-content
    // shape, where ProxyRequest.Content becomes the measured copy. A flag, never a
    // delegate: a per-request delegate here costs every CredProx-routed request a
    // closure it never used (~113 B), and CredProxRequestStateShapeTests fails the
    // battery if a delegate ever rides this state again.
    private readonly bool _forwarderBodyShape;

    /// <summary>
    /// The measured-body hand-off seam for features that need the whole outbound body
    /// (a signing stage computing <c>bodyHash</c>, for example): counts the bytes out
    /// up to <paramref name="maxBytes"/>, and installs the measured copy as the body
    /// that flows onward. On the forwarder the outgoing content is a one-shot view of
    /// the request body — reading it would burn the single serialization the forwarder
    /// pumps at send time — so the counted read takes the request body itself and the
    /// copy is installed back on the request the forwarder pumps, with the measured
    /// content length. Other hosts read <see cref="ProxyRequest"/>.<c>Content</c>, and
    /// it becomes a byte copy carrying the original headers except the framing ones
    /// which would contradict the measured length.
    /// <para>
    /// The contract of <see langword="null"/> is narrow on purpose: it is returned only
    /// when this method counted more than <paramref name="maxBytes"/> itself — the cap
    /// is measured here, never declared by the content — so a caller answers an overrun
    /// with <c>413</c> without inspecting any exception's shape. Any other read failure
    /// propagates with its own cause, and on an overrun or a failure the body onward is
    /// untouched.
    /// </para>
    /// </summary>
    /// <param name="maxBytes">The most bytes this hand-off may buffer.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>
    /// The measured body bytes; <see langword="null"/> only when the counted size
    /// passed <paramref name="maxBytes"/>.
    /// </returns>
    public async Task<byte[]?> MeasureOutgoingBodyAsync(long maxBytes, CancellationToken cancellationToken)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);
        // The instance-wide aggregate bound rides the measure seam; a host without
        // the counter (or with the bound disabled) measures per stream exactly as
        // before. The reservation is held for the request's lifetime and released
        // when the response completes, so the cap counts buffered bodies still held
        // after measurement, not only concurrent measurement reads.
        var services = HttpContext.RequestServices;
        var aggregate = services?.GetService<AggregateBodyCounter>();
        var aggregateMax = services?.GetService<CredProxCoreOptions>()?.MaxAggregateBodyBytes ?? 0;
        void HoldForRequestLifetime(byte[]? measured)
        {
            if (aggregate is not null && aggregateMax > 0 && measured is not null)
            {
                var held = measured.Length;
                HttpContext.Response.OnCompleted(() =>
                {
                    aggregate.Release(held);
                    return Task.CompletedTask;
                });
            }
        }

        if (_forwarderBodyShape)
        {
            // Forwarder host: the outgoing content belongs to the forwarder and is
            // serialized exactly once, so the read takes — and the copy re-installs on —
            // the stream the forwarder pumps at send time. The exact hashed bytes flow
            // to the upstream and the measured length goes on the forwarder's own
            // content, which travels as the outbound Content-Length; framing headers
            // live on the message, which the forwarder already owns, and the content
            // reference stays the forwarder's, so its guard holds.
            var measured = await ReadUpToCapAsync(HttpContext.Request.Body, maxBytes, cancellationToken, aggregate, aggregateMax)
                .ConfigureAwait(false);
            HoldForRequestLifetime(measured);
            if (measured is not null)
            {
                HttpContext.Request.Body = new MemoryStream(measured);
                if (ProxyRequest.Content is { } outgoing)
                {
                    outgoing.Headers.ContentLength = measured.LongLength;
                }
            }

            return measured;
        }

        if (ProxyRequest.Content is not { } content)
        {
            return [];
        }

        var copied = await ReadUpToCapAsync(content, maxBytes, cancellationToken, aggregate, aggregateMax).ConfigureAwait(false);
        HoldForRequestLifetime(copied);
        if (copied is null)
        {
            return null;
        }

        var buffered = new ByteArrayContent(copied);
        buffered.Headers.CopyHeadersExceptFramingFrom(content.Headers);

        ProxyRequest.Content = buffered;
        return copied;
    }

    /// <summary>The inbound request this state belongs to.</summary>
    public HttpContext HttpContext { get; }

    /// <summary>
    /// The outbound request being built. Header hygiene and credential attachment operate
    /// on it; the caller's <c>Authorization</c> is replaced, never merged, by the attacher.
    /// </summary>
    public HttpRequestMessage ProxyRequest { get; }

    /// <summary>
    /// The upstream response, set by <see cref="ResponseDispatchHandler"/> at the end of
    /// the outbound pipeline — after refresh-on-401 settled and before YARP copies
    /// anything to the caller; <see langword="null"/> until then.
    /// Response features (<see cref="Abstractions.IResponseFeature"/>) read and reshape
    /// the response through this — a feature that wraps the body stream takes ownership.
    /// </summary>
    public HttpResponseMessage? ProxyResponse { get; internal set; }

    /// <summary>
    /// The opaque selection the credential provider recorded for this request (see
    /// <see cref="Abstractions.CredentialRequestContext.ProviderSelection"/>), carried from
    /// the attach step to the response features. <see langword="null"/> when the provider
    /// recorded nothing.
    /// </summary>
    public object? ProviderSelection { get; internal set; }

    /// <summary>
    /// Set by a destination feature to override the outbound address prefix for this
    /// request; applied to the transform context after the pipeline runs.
    /// </summary>
    public string? DestinationPrefix { get; set; }

    /// <summary>
    /// The final outbound path, after every YARP path transform has run. Set by the core
    /// transform provider before the pipeline. YARP assembles
    /// <see cref="HttpRequestMessage.RequestUri"/> only after all transforms complete, so
    /// a feature that signs or inspects the outbound path must read this — on the live
    /// pipeline <see cref="ProxyRequest"/>.<c>RequestUri</c> is still <see langword="null"/>
    /// while features run.
    /// </summary>
    public string? OutboundPath { get; internal set; }

    /// <summary>
    /// The final outbound query (leading <c>?</c> included, <see langword="null"/> when
    /// empty), after every YARP query transform has run; see <see cref="OutboundPath"/>
    /// for why <see cref="ProxyRequest"/> cannot answer this during the pipeline.
    /// </summary>
    public string? OutboundQuery { get; internal set; }

    /// <summary>
    /// Rebuilds the outbound URI exactly as YARP assembles it after the last transform:
    /// destination prefix (the admitted destination's, else the selected cluster
    /// destination's) + final path + final query. <see langword="null"/> when no prefix is
    /// known. A RequestUri assigned during the transforms survives YARP's final assembly
    /// unchanged, so a feature that needs the final URI early builds it from these parts.
    /// </summary>
    internal Uri? BuildOutboundUri()
    {
        var prefix = DestinationPrefix
            ?? HttpContext.Features.Get<IReverseProxyFeature>()?.ProxiedDestination?.Model?.Config?.Address;
        if (string.IsNullOrEmpty(prefix))
        {
            return null;
        }

        var path = OutboundPath ?? "/";
        var query = OutboundQuery ?? string.Empty;
        return new Uri(
            prefix.TrimEnd('/') + (path.StartsWith("/", StringComparison.Ordinal) ? path : "/" + path) + query,
            UriKind.Absolute);
    }

    /// <summary>
    /// The request's partition value once admitted by an allow-list; <see langword="null"/>
    /// until then. Nothing may use a partition value that is not in this property —
    /// admission is the only way it gets set.
    /// </summary>
    public string? Partition { get; internal set; }

    // The registry generations this request reads: the first feature to read a
    // registry snapshots it here and every later feature of the same request
    // reuses it, so a reload landing between two reads cannot mix generations.
    internal CredentialRegistry? CredentialSnapshot { get; set; }
    internal DestinationRegistry? DestinationSnapshot { get; set; }

    /// <summary>The admitted destination entry, when a destination feature resolved one.</summary>
    internal DestinationEntry? Destination { get; set; }

    /// <summary>
    /// Set once a feature short-circuited the request; the pipeline stops and the forward
    /// is skipped.
    /// </summary>
    public bool IsAborted { get; private set; }

    /// <summary>
    /// The name of the credential the attach feature placed on the request; <see langword="null"/>
    /// until it runs. Never a secret value — the credential's registry name.
    /// </summary>
    internal string? AttachedCredential { get; set; }

    /// <summary>
    /// Short-circuits the request with a <c>application/problem+json</c> response carrying
    /// the CredProx error code. The response is written immediately; the pipeline
    /// stops after this feature returns.
    /// </summary>
    /// <param name="statusCode">The HTTP status to return.</param>
    /// <param name="code">The <c>credprox.*</c> error code; never contains request values.</param>
    /// <param name="title">A static, caller-safe description.</param>
    /// <param name="retryAfter">
    /// Optional <c>Retry-After</c> value in seconds (caller budgets); omitted for
    /// every other abort.
    /// </param>
    /// <returns>Completes when the response is written.</returns>
    public ValueTask AbortAsync(int statusCode, string code, string title, TimeSpan? retryAfter = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(code);
        ArgumentException.ThrowIfNullOrEmpty(title);

        if (IsAborted)
        {
            return ValueTask.CompletedTask; // first abort wins
        }

        IsAborted = true;
        RecordRefusal(code);
        return CredProxProblemResponses.WriteAsync(
            HttpContext.Response, statusCode, code, title, default, retryAfter);
    }

    /// <summary>
    /// Aborts with extra structured problem members (consent signalling): the
    /// members join the body after <c>code</c> for machine readers. Internal by design —
    /// plugin features use the public overload; the built-in consent mapping carries the
    /// only extension member the core writes (<c>authorize_url</c>).
    /// </summary>
    internal ValueTask AbortAsync(
        int statusCode,
        string code,
        string title,
        IReadOnlyDictionary<string, object?> extensions)
    {
        ArgumentException.ThrowIfNullOrEmpty(code);
        ArgumentException.ThrowIfNullOrEmpty(title);
        ArgumentNullException.ThrowIfNull(extensions);

        if (IsAborted)
        {
            return ValueTask.CompletedTask; // first abort wins
        }

        IsAborted = true;
        RecordRefusal(code);
        return CredProxProblemResponses.WriteAsync(
            HttpContext.Response, statusCode, code, title, default, null, extensions);
    }

    // The one place every CredProx problem response passes through: the refusal counter,
    // the once-at-Information log line and the activity tags all hang off here, so no
    // feature adds its own. Route and caller are bounded (registry ids, "anonymous");
    // the log carries no request values beyond them.
    private void RecordRefusal(string code)
    {
        var route = HttpContext.Features.Get<IReverseProxyFeature>()?.Route?.Config?.RouteId ?? "none";
        var caller = HttpContext.User.FindFirst(CallerIdentity.CallerClaimType)?.Value ?? "anonymous";

        CredProxDiagnostics.RecordRefused(code, route, caller);
        CredProxDiagnostics.EnrichActivity(
            route, caller, AttachedCredential, Destination?.Name, "refused", code);

        // Hand-built contexts (unit tests) carry no service provider; the log line is
        // best-effort there and never the reason an abort fails.
        (HttpContext.RequestServices as IServiceProvider)
            ?.GetService<ILogger<CredProxRequestState>>()
            ?.LogInformation(
                RefusalEventId,
                "Request refused with {Code} on route {Route} for caller {Caller}.",
                code, route, caller);
    }

    private static readonly EventId RefusalEventId = new(7001, "CredProxRefused");

    /// <summary>
    /// Copies the content through <see cref="HttpContent.CopyToAsync(Stream, CancellationToken)"/> —
    /// the one read path every <see cref="HttpContent"/> supports, including the
    /// forwarder's own content type, whose stream shortcut throws — counting every byte
    /// a counted size past <paramref name="maxBytes"/> yields <see langword="null"/> and
    /// any other failure propagates with its own cause.
    /// </summary>
    private static async Task<byte[]?> ReadUpToCapAsync(
        HttpContent content, long maxBytes, CancellationToken cancellationToken,
        AggregateBodyCounter? aggregate = null, long aggregateMax = 0)
    {
        using var buffer = new BoundedCountingStream(maxBytes, aggregate, aggregateMax);
        try
        {
            await content.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (BodyOverCapException)
        {
            return null;
        }

        buffer.HandedOff = true;

        return buffer.WrittenBytes();
    }

    /// <summary>
    /// The same counted copy over a bare stream — the request body the forwarder pumps
    /// at send time, when reading the one-shot outgoing content would burn the
    /// forwarder's only serialization.
    /// </summary>
    private static async Task<byte[]?> ReadUpToCapAsync(
        Stream body, long maxBytes, CancellationToken cancellationToken,
        AggregateBodyCounter? aggregate = null, long aggregateMax = 0)
    {
        using var buffer = new BoundedCountingStream(maxBytes, aggregate, aggregateMax);
        try
        {
            await body.CopyToAsync(buffer, cancellationToken).ConfigureAwait(false);
        }
        catch (BodyOverCapException)
        {
            return null;
        }

        buffer.HandedOff = true;
        return buffer.WrittenBytes();
    }

    /// <summary>Thrown by <see cref="BoundedCountingStream"/> the moment a write would
    /// carry the count past the cap; the copy stops there and nothing over the cap is kept.</summary>
    private sealed class BodyOverCapException : Exception
    {
        public BodyOverCapException()
            : base("The content is larger than the configured body cap.")
        {
        }
    }

    /// <summary>
    /// A write-only sink that counts every byte and refuses any write crossing
    /// <paramref name="maxBytes"/> with <see cref="BodyOverCapException"/> before storing
    /// any of it — the cap is measured by the reader, never declared by the content.
    /// </summary>
    private sealed class BoundedCountingStream(long maxBytes, AggregateBodyCounter? aggregate, long aggregateMax) : Stream
    {
        private readonly MemoryStream _inner = new();
        private long _count;
        public override bool CanRead => false;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override void Write(byte[] buffer, int offset, int count) =>
            Append(buffer.AsSpan(offset, count));
        public override void Write(ReadOnlySpan<byte> buffer) => Append(buffer);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            Write(buffer, offset, count);
            return Task.CompletedTask;
        }
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Write(buffer.Span);
            return ValueTask.CompletedTask;
        }
        public override void Flush()
        {
        }
        public override long Length => _inner.Length;
        public override long Position
        {
            get => _inner.Length;
            set => throw new NotSupportedException();
        }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public byte[] WrittenBytes() => _inner.ToArray();
        // Set when the counted bytes leave with a successful read: the caller then
        // holds the reservation for the request's lifetime and releases it when the
        // response completes. A failed read releases its partial count here.
        public bool HandedOff;

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
                if (aggregate is not null && !HandedOff && _count > 0)
                {
                    aggregate.Release(_count);
                }
            }

            base.Dispose(disposing);
        }
        private void Append(ReadOnlySpan<byte> bytes)
        {
            if (_count + bytes.Length > maxBytes)
            {
                throw new BodyOverCapException();
            }

            // The aggregate bound is checked per write, so concurrent measured
            // streams cannot each sit just under the per-stream cap; a non-positive
            // bound disables it entirely.
            if (aggregate is not null && aggregateMax > 0 && !aggregate.TryAdd(bytes.Length, aggregateMax))
            {
                throw new BodyOverCapException();
            }

            _inner.Write(bytes);
            _count += bytes.Length;
        }
    }
}

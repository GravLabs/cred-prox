using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Http;
using CredProx.Abstractions;

namespace CredProx;

/// <summary>
/// Refresh-on-401 as an outbound <see cref="DelegatingHandler"/>: on a 401 the cached token is invalidated, a fresh one
/// is obtained, and the request is sent once more. A second 401 is returned to the caller —
/// never a loop. The invalidation refuses a refresh while the cached token is the one this
/// request carried and was force-refreshed within the cool-down; that 401 goes back as is.
/// Idempotent methods retry by default; non-idempotent ones only when
/// <see cref="RefreshOn401Options.RetryNonIdempotent"/> is enabled and the body fits the
/// buffer limit — a body of unknown length (streamed, unbuffered) is never retried and
/// never buffered.
/// </summary>
/// <remarks>
/// <para>
/// Two composition modes. The fixed constructor owns the credential: it acquires and
/// attaches before the first send (standalone use). The resolver constructor is for the
/// per-cluster composition in <c>CredProxForwarderHttpClientFactory</c>: the credential
/// attach feature has already acquired and attached, the handler only resolves the
/// <see cref="TokenRefreshTargets"/> from each request to act on a 401, and requests
/// without targets pass through untouched.
/// </para>
/// <para>
/// The retried clone re-applies <c>Version</c>, <c>VersionPolicy</c> and the message
/// <c>Options</c> (preserving each option key's value type), so a retry behaves like the
/// original on the wire and downstream handlers still see their options.
/// </para>
/// </remarks>
[Experimental("CREDPROX001")]
internal sealed class TokenRefreshHandler : DelegatingHandler
{
    private readonly Func<HttpRequestMessage, TokenRefreshTargets?> _resolveTargets;
    private readonly bool _acquireOnSend;
    private readonly RefreshOn401Options _options;
    private readonly long _aggregateMax;

    /// <summary>
    /// Creates the handler over one credential's fixed acquire/invalidate/attach steps; the
    /// handler acquires and attaches before the first send.
    /// </summary>
    /// <param name="acquire">Obtains the current credential value (typically through the token cache).</param>
    /// <param name="invalidate">Drops the cached value so the next acquire refetches.</param>
    /// <param name="attach">Places a value on a request message.</param>
    /// <param name="options">Retry policy.</param>
    public TokenRefreshHandler(
        Func<CancellationToken, ValueTask<string>> acquire,
        Action invalidate,
        Action<HttpRequestMessage, string> attach,
        RefreshOn401Options options)
    {
        ArgumentNullException.ThrowIfNull(invalidate);
        var targets = new TokenRefreshTargets(acquire, () =>
        {
            invalidate();
            return true;
        }, attach);
        _resolveTargets = _ => targets;
        _acquireOnSend = true;
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>
    /// Creates the handler for per-cluster composition: the credential was already acquired
    /// and attached upstream of this handler, and each request carries its own
    /// <see cref="TokenRefreshTargets"/> as resolved by <paramref name="targetResolver"/>.
    /// A request without targets is sent through untouched.
    /// </summary>
    /// <param name="targetResolver">Resolves the per-request targets, or <see langword="null"/>.</param>
    /// <param name="options">Retry policy.</param>
    /// <param name="aggregateMax">
    /// The instance-wide aggregate body bound; the pre-buffer is capped by it as well
    /// as by the retry bound. <see langword="0"/> disables the aggregate cap.
    /// </param>
    public TokenRefreshHandler(
        Func<HttpRequestMessage, TokenRefreshTargets?> targetResolver,
        RefreshOn401Options options,
        long aggregateMax = 0)
    {
        _resolveTargets = targetResolver ?? throw new ArgumentNullException(nameof(targetResolver));
        _acquireOnSend = false;
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _aggregateMax = aggregateMax;
    }

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var targets = _resolveTargets(request);
        if (targets is null)
        {
            return await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }

        if (_acquireOnSend)
        {
            var initial = await targets.Acquire(cancellationToken).ConfigureAwait(false);
            targets.Attach(request, initial);
        }

        // Buffer before the first send when a retry is possible: on the live path the
        // content is YARP's stream, readable once, and the 401 retry below would fail
        // re-reading it. A known length over the cap is left unbuffered and never retried.
        // The pre-buffer is capped by the aggregate bound as well as the retry bound:
        // a buffered copy outside the aggregate bound would let one request hold more
        // body than the whole proxy is allowed to measure.
        var bufferCap = _aggregateMax > 0
            ? Math.Min(_options.MaxRetriedBodyBytes, _aggregateMax)
            : _options.MaxRetriedBodyBytes;
        if (ShouldRetry(request) && request.Content is { } preContent
            && preContent.Headers.ContentLength is { } declared
            && declared <= bufferCap)
        {
            var buffered = await preContent.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
            var copy = new ByteArrayContent(buffered);

            // request.Content is still preContent here. Reading it back through the request
            // keeps preContent from living across the await, so it stays out of this method's
            // state machine, which every send through the handler allocates.
            copy.Headers.CopyHeadersFrom(request.Content!.Headers);

            request.Content = copy;
        }

        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized || !ShouldRetry(request))
        {
            return response;
        }

        byte[]? body = null;
        if (request.Content is { } content)
        {
            // A streamed or over-cap body is never retried: a 401-triggered POST must not
            // amplify an attacker-sized stream into memory.
            body = await ProxyRequestCloner
                .TryBufferForReplayAsync(content, bufferCap, cancellationToken)
                .ConfigureAwait(false);
            if (body is null)
            {
                return response;
            }
        }

        // The invalidation compares against the value this request carried and refuses a
        // refresh inside the per-key cool-down: then the caller gets the upstream's 401.
        if (!targets.Invalidate())
        {
            return response;
        }

        string fresh;
        try
        {
            fresh = await targets.Acquire(cancellationToken).ConfigureAwait(false);
        }
        catch (ConsentRequiredException)
        {
            // Consent is an interactive step, not a transient failure: a retry
            // cannot help, and letting this escape would turn the upstream 401 into a 500
            // on the proxy path. The caller receives the upstream's own 401 — the same
            // answer a second 401 gets.
            return response;
        }
        catch
        {
            response.Dispose(); // any other failure discards the response, as before
            throw;
        }

        response.Dispose();

#pragma warning disable CA2000 // YARP disposes the forwarded request once SendAsync completes.
        var retry = ProxyRequestCloner.Clone(request, body);
#pragma warning restore CA2000
        targets.Attach(retry, fresh);
        return await base.SendAsync(retry, cancellationToken).ConfigureAwait(false);
    }

    private bool ShouldRetry(HttpRequestMessage request) =>
        IsIdempotent(request.Method) || _options.RetryNonIdempotent;

    private static bool IsIdempotent(HttpMethod method) =>
        HttpMethod.Get.Equals(method) ||
        HttpMethod.Head.Equals(method) ||
        HttpMethod.Options.Equals(method) ||
        HttpMethod.Trace.Equals(method) ||
        HttpMethod.Put.Equals(method) ||
        HttpMethod.Delete.Equals(method);
}

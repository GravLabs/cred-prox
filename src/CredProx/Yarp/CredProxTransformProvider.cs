using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Yarp.ReverseProxy.Model;
using Yarp.ReverseProxy.Transforms;
using Yarp.ReverseProxy.Transforms.Builder;

namespace CredProx;

/// <summary>
/// The single YARP transform adapter for the CredProx request pipeline
/// <see cref="Abstractions.IRequestFeature"/> implementations map to a YARP request
/// transform. One transform is added per route: it publishes
/// the <see cref="CredProxRequestState"/>, runs the stage-ordered pipeline against it
/// and — unless a feature short-circuited — applies the resolved destination override.
/// </summary>
/// <remarks>
/// Short-circuiting relies on YARP's documented behavior that a transform which sets the
/// response makes the forwarder skip the proxy call, asserted against YARP 2.3: no
/// forward, no token call.
/// The response direction is deliberately not a YARP response transform: by the time
/// those run, YARP has already copied the upstream headers to the caller. The state this
/// transform publishes travels on the outbound message so the response dispatcher in
/// <see cref="CredProxForwarderHttpClientFactory"/> runs the features pre-copy.
/// Trailer fields are the one response direction that does run as a YARP response
/// transform: their values only arrive with the body's final bytes, and YARP copies
/// them onto the caller-facing trailer set after the body copy, just before the
/// trailer frame is written.
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class CredProxTransformProvider : ITransformProvider
{
    private readonly CredProxPipeline _pipeline;
    private readonly ILogger<CredProxTransformProvider> _logger;
    private readonly CredProxAuditRecorder _audit;
    private readonly CredProxScrubbingOptions _scrubbing;

    /// <summary>Creates the provider over the stage-ordered pipeline.</summary>
    /// <param name="pipeline">The registered request pipeline.</param>
    /// <param name="logger">Logs unexpected feature failures.</param>
    /// <param name="audit">
    /// The audit recorder; started before the pipeline so every processed request —
    /// including one a feature short-circuits — gets its record.
    /// </param>
    /// <param name="scrubbing">
    /// The scrubbing options; the trailer-field scrub respects the global
    /// <c>CredProx:Scrubbing:Enabled</c> opt-out like every other scrub.
    /// </param>
    internal CredProxTransformProvider(
        CredProxPipeline pipeline,
        ILogger<CredProxTransformProvider> logger,
        CredProxAuditRecorder audit,
        CredProxScrubbingOptions scrubbing)
    {
        _pipeline = pipeline ?? throw new ArgumentNullException(nameof(pipeline));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _audit = audit ?? throw new ArgumentNullException(nameof(audit));
        _scrubbing = scrubbing ?? throw new ArgumentNullException(nameof(scrubbing));
    }

    /// <inheritdoc />
    public void ValidateRoute(Yarp.ReverseProxy.Transforms.Builder.TransformRouteValidationContext context)
    {
        // Route-level validation is the startup validator's job (registry cross-checks)
        // the transform itself adds nothing route-shape-specific.
    }

    /// <inheritdoc />
    public void ValidateCluster(Yarp.ReverseProxy.Transforms.Builder.TransformClusterValidationContext context)
    {
        // As above, for clusters.
    }

    /// <inheritdoc />
    public void Apply(TransformBuilderContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        context.AddRequestTransform(ApplyRequestAsync);

        // Trailer-field scrubbing: a trailer's values only
        // arrive with the body's final bytes — the message-side scrubber above
        // sees an empty trailer set at the response-shape moment. YARP's final
        // response step copies the upstream trailer fields onto the
        // caller-facing trailer set and then runs response-trailer transforms:
        // this one point is after the values exist and before the caller is
        // handed the trailer frame. It rewrites the caller-facing set in place
        // a host transform registered after this one can deliberately re-add a
        // value it read from the upstream message, which is the host speaking
        // not the proxy leaking.
        context.AddResponseTrailersTransform(ScrubTrailers);
    }

    /// <summary>
    /// Creates the request's state, runs the request pipeline, and carries the final
    /// outbound shape back to YARP unless a feature answered the request itself.
    /// </summary>
    private async ValueTask ApplyRequestAsync(RequestTransformContext transformContext)
    {
        var httpContext = transformContext.HttpContext;
        var state = new CredProxRequestState(
            httpContext,
            transformContext.ProxyRequest,
            forwarderBodyShape: true);
        httpContext.Features.Set(state);

        // The response direction runs at the end of the outbound pipeline: carry the
        // state on the outbound message (the same channel as the refresh targets) so the
        // dispatcher there reaches this request's features.
        transformContext.ProxyRequest.Options.Set(CredProxRequestOptions.RequestState, state);

        // Route-level transforms (path rewrites, query transforms) have already run —
        // global providers are appended after them — but YARP assembles RequestUri only
        // after every transform completes. Carry the final path/query on the state so
        // the Sign stage signs the request as the vendor will receive it.
        // The encoded form travels: Path.Value is decoded, and a decoded %3F or
        // %23 would become a query separator or a fragment on the wire.
        state.OutboundPath = transformContext.Path.HasValue ? transformContext.Path.ToUriComponent() : "/";
        state.OutboundQuery = transformContext.Query.QueryString.HasValue
            ? transformContext.Query.QueryString.Value
            : null;
        var originalQuery = state.OutboundQuery;
        _audit.Begin(httpContext);

        // The overhead probe: CredProx's own request-feature cost, stopped before the
        // forward so the upstream call never enters it. Stopwatch.GetTimestamp, no
        // allocation per request.
        long overheadStart = Stopwatch.GetTimestamp();

        try
        {
            await _pipeline.ApplyRequestAsync(httpContext, transformContext.CancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (transformContext.CancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (!state.IsAborted)
        {
            // A feature failed unexpectedly; the caller gets a static problem
            // response, the detail goes to the log (messages are value-free by
            // construction, and this is the last net).
            _logger.LogError(ex, "The CredProx request pipeline failed for this request.");
            await state
                .AbortAsync(StatusCodes.Status500InternalServerError, ProblemCodes.InternalError,
                    "The proxy failed to process the request.")
                .ConfigureAwait(false);
        }

        if (state.IsAborted)
        {
            RecordOverhead(httpContext, state, "refused", Stopwatch.GetElapsedTime(overheadStart));
            return; // response set: the forwarder skips the proxy call
        }

        // An upgrade request tunnels raw frames once the 101 lands: no response
        // feature can see them. With scrubbing on the caller expects redaction on
        // everything the proxy touches, so the upgrade is refused rather than
        // silently unscrubbed. Caller auth, the allow-list and credential attach
        // have already run above: an unauthenticated caller still gets its own
        // problem, not this one.
        if (_scrubbing.Enabled && UpgradeRequests.IsUpgradeRequest(httpContext))
        {
            _logger.LogWarning(
                "The request asked for a connection upgrade while response scrubbing is enabled; it was refused.");
            await state
                .AbortAsync(
                    StatusCodes.Status403Forbidden, ProblemCodes.UpgradeRefused,
                    "Connection upgrades are refused while response scrubbing is enabled; "
                        + "the proxy cannot redact the frames of an open socket.")
                .ConfigureAwait(false);
            RecordOverhead(httpContext, state, "refused", Stopwatch.GetElapsedTime(overheadStart));
            return;
        }

        // The request features are done and the request will be forwarded: record the
        // overhead (route + outcome) and tag the request activity as forwarded. The
        // upstream call has not started, so nothing beyond CredProx's own work is in
        // the measurement.
        RecordOverhead(httpContext, state, "forwarded", Stopwatch.GetElapsedTime(overheadStart));

        // A ShapeHeaders feature may have rewritten the outbound query (the caller's
        // query-parameter key is stripped there). A RequestUri assigned during the
        // transforms survives YARP's final assembly unchanged — the query-placement
        // credential relies on exactly this — so carry the rewrite by building the final
        // URI here, from the same parts the credential's rebuild uses. Skipped when a URI
        // is already assigned: a credential that rebuilt it read the stripped snapshot
        // (ShapeHeaders runs before AttachCredential), so nothing more to carry.
        if (!string.Equals(state.OutboundQuery, originalQuery, StringComparison.Ordinal)
            && transformContext.ProxyRequest.RequestUri is null
            && state.BuildOutboundUri() is { } outboundUri)
        {
            transformContext.ProxyRequest.RequestUri = outboundUri;
        }

        if (state.DestinationPrefix is { } prefix)
        {
            transformContext.DestinationPrefix = prefix;
        }
    }

    // Records the pipeline overhead for one request and tags its activity. The elapsed
    // time is measured by the caller and stops before the forward, so the upstream call
    // never enters it. Route and caller are bounded tags (route id, registry caller id or
    // "anonymous"); the credential and destination tags carry names, never values.
    private static void RecordOverhead(
        HttpContext httpContext, CredProxRequestState state, string outcome, TimeSpan elapsed)
    {
        // Zero-cost when unobserved: with no meter listener and no recording activity,
        // nothing below runs — not even the route and caller lookups.
        if (!CredProxDiagnostics.PipelineDuration.Enabled
            && Activity.Current is not { IsAllDataRequested: true })
        {
            return;
        }

        var route = httpContext.Features.Get<IReverseProxyFeature>()?.Route?.Config?.RouteId ?? "none";
        var caller = httpContext.User
            .FindFirst(CredProx.Abstractions.CallerIdentity.CallerClaimType)?.Value ?? "anonymous";
        CredProxDiagnostics.RecordPipelineDuration(elapsed.TotalSeconds, route, outcome);
        CredProxDiagnostics.EnrichActivity(
            route, caller, state.AttachedCredential, state.Destination?.Name, outcome, null);
    }

    private ValueTask ScrubTrailers(ResponseTrailersTransformContext transformContext)
    {
        if (_scrubbing.Enabled
            && transformContext.HttpContext.Features.Get<CredProxInjectedSecrets>() is { HasAny: true } secrets
            && transformContext.HttpContext.Features.Get<IHttpResponseTrailersFeature>()?.Trailers is { } outgoing
            && ResponseScrubFeature.ScrubTrailers(outgoing, secrets.Values) is > 0)
        {
            _logger.LogWarning(
                "The upstream response carried the request's injected credential in a response trailer; "
                + "the caller received a scrubbed copy.");
            var (route, credential) = ResponseScrubFeature.Tags(transformContext.HttpContext, secrets);
            CredProxDiagnostics.RecordRedaction(route, credential);
        }

        return ValueTask.CompletedTask;
    }
}

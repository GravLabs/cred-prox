using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace CredProx;

/// <summary>
/// The built-in <see cref="Stage.ShapeHeaders"/> feature that removes a caller's
/// query-parameter key from the outbound query (M61): a caller that presented its key in
/// the parameter named by <c>QueryParameterName</c> must not have that key travel to the
/// vendor. Segments are dropped by the name the request parser sees — a literal '+' is a
/// space and percent escapes are decoded, as in the parser — while every other segment is
/// forwarded verbatim, so the vendor sees the caller's query with exactly the key segment
/// gone; the configured name itself is startup-restricted to URL-unreserved characters,
/// so it never needs an encoding. Where the caller is
/// not authenticated or never configured the option, the request is untouched. CredProx
/// never writes the value to a log, and HMAC signing (a later stage) signs the stripped
/// query, so signatures match what the vendor receives.
/// </summary>
[Experimental("CREDPROX001")]
internal sealed class QueryParameterKeyStripFeature : IRequestFeature
{
    /// <inheritdoc />
    public Stage Stage => Stage.ShapeHeaders;

    /// <inheritdoc />
    public ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        // Both marks are needed: an authenticated caller (the AuthenticateCaller stage
        // publishes the identity feature) and a caller that configured the option. The
        // registry rides caller-auth hosts only, hence the RequestServices lookup — no
        // constructor dependency and no effect on a host without caller auth.
        if (context.Features.Get<CredProxRequestState>() is not { } state
            || context.Features.Get<CallerIdentity>() is not { } identity
            || context.RequestServices.GetService<CallerRegistryProvider>() is not { } registry
            || !registry.Current.TryGet(identity.CallerId, out var definition)
            || definition.QueryParameterName is not { } name)
        {
            return ValueTask.CompletedTask;
        }

        var query = state.OutboundQuery;
        if (string.IsNullOrEmpty(query) || query == "?")
        {
            return ValueTask.CompletedTask;
        }

        var segments = query.TrimStart('?').Split('&');
        var kept = new List<string>(segments.Length);
        foreach (var segment in segments)
        {
            var separator = segment.IndexOf('=');
            var rawName = separator < 0 ? segment : segment[..separator];
            // Decode the candidate name the way ASP.NET's query parser does — a literal
            // '+' is a space, then percent-decode, in that order (the same shape
            // CredentialAttachFeature's scanner uses) — so this strip and the handler's
            // Request.Query read can never disagree about which segment the key rode in
            // on. The binder already refuses configured names that need any encoding;
            // this parity is the belt that holds even if that rule one day moves.
            var candidateName = Uri.UnescapeDataString(rawName.Replace('+', ' '));
            if (IsConfiguredQueryName(candidateName, name))
            {
                continue;
            }

            kept.Add(segment);
        }

        if (kept.Count == segments.Length)
        {
            // Nothing carried the configured name: byte-for-byte the untouched query.
            return ValueTask.CompletedTask;
        }

        // The rewrite rides the state only. The proxy request's URI is still null on the
        // live pipeline (YARP assembles it after the transforms), and the query-placement
        // credential that rebuilds it reads this same stripped snapshot; the transform
        // tail carries the rewrite into the assembled URL.
        state.OutboundQuery = kept.Count > 0 ? "?" + string.Join('&', kept) : null;
        return ValueTask.CompletedTask;
    }

    // The one definition of "this query segment carries the configured name": the
    // reader's Request.Query collection is case-insensitive, so the strip must match
    // names the same way or a case variant authenticates and stays in the URL.
    internal static bool IsConfiguredQueryName(string candidateName, string? configuredName) =>
        configuredName is not null && string.Equals(candidateName, configuredName, StringComparison.OrdinalIgnoreCase);
}

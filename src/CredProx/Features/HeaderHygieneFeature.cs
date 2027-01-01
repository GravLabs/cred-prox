using System.Diagnostics.CodeAnalysis;
using System.Net.Http.Headers;
using System.Text;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace CredProx;

/// <summary>
/// The built-in <see cref="Stage.ShapeHeaders"/> feature implementing
/// header hygiene: the inbound key header never reaches the upstream, the
/// caller's own <c>Authorization</c> and <c>Cookie</c> are removed on every route
/// (; a route opts out with metadata <c>CredProx.CallerHeaderStrip = "off"</c>
/// the presented credential is always removed regardless), the method- and URL-override
/// headers (<c>X-HTTP-Method-Override</c>, <c>X-HTTP-Method</c>, <c>X-Method-Override</c>,
/// <c>X-Original-URL</c>, <c>X-Rewrite-URL</c>) are removed on every route, and the partition header is
/// removed when the resolved destination declares
/// <c>StripHeader: true</c>. Runs after destination resolution (which reads the partition
/// header) and before credential attachment (which must not be shadowed by caller
/// headers — and which replaces the stripped <c>Authorization</c> slot with the
/// vendor's own credential).
/// </summary>
[Experimental("CREDPROX001")]
public sealed class HeaderHygieneFeature : IRequestFeature
{
    /// <summary>The only route-metadata value that opts a route out of the caller-header strip.</summary>
    public const string OptOutValue = "off";

    // Headers that frameworks and gateways read as the real method or path of a request.
    private static readonly string[] OverrideHeaders =
    [
        "X-HTTP-Method-Override", "X-HTTP-Method", "X-Method-Override", "X-Original-URL", "X-Rewrite-URL",
    ];

    private readonly CredProxCoreOptions _options;
    private readonly string? _callerAuthHeader;

    /// <summary>Creates the feature.</summary>
    /// <param name="options">The core options carrying the inbound key header name.</param>
    /// <param name="configuration">
    /// The application configuration root. <c>CredProx:CallerAuth:HeaderName</c> (default
    /// <c>X-CredProx-Key</c>) names the header the caller-auth add-on authenticates with
    /// it is stripped from the outbound request too, whether or
    /// not any add-on is registered — a key presented to a host without caller auth must
    /// not ride upstream either. The core reads the configured name, never a key type.
    /// </param>
    public HeaderHygieneFeature(CredProxCoreOptions options, IConfiguration configuration)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        ArgumentNullException.ThrowIfNull(configuration);
        var header = configuration["CredProx:CallerAuth:HeaderName"];
        _callerAuthHeader = string.IsNullOrEmpty(header) ? "X-CredProx-Key" : header;
    }

    /// <inheritdoc />
    public Stage Stage => Stage.ShapeHeaders;

    /// <inheritdoc />
    public async ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Features.Get<CredProxRequestState>() is not { } state)
        {
            return;
        }

        if (!string.IsNullOrEmpty(_options.InboundKeyHeader))
        {
            state.ProxyRequest.Headers.Remove(_options.InboundKeyHeader);
        }

        if (_callerAuthHeader is not null)
        {
            state.ProxyRequest.Headers.Remove(_callerAuthHeader);
        }

        // seam view: when the winning credential arrived in a
        // request header, that header IS the credential — the upstream must never see it.
        // Credential attachment runs after this stage and puts the vendor's own value in
        // its place. Paths whose credential is not a header value set no marker, so their
        // header behaviour is byte-for-byte unchanged.
        if (context.Features.Get<PresentedCredential>() is { } presented)
        {
            state.ProxyRequest.Headers.Remove(presented.HeaderName);
        }

        // finding: the caller's own Authorization and Cookie are removed on
        // every route. Credential attachment runs at a later stage, so the credential
        // CredProx attaches — including one placed in the Authorization header — puts
        // the vendor's own value in the stripped slot and survives; the presented
        // credential was already removed above, switch or no switch. A route opts out
        // with CredProx.CallerHeaderStrip = "off" ; any other
        // value strips like every other route.
        if (!IsCallerHeaderStripOff(context))
        {
            state.ProxyRequest.Headers.Remove("Authorization");
            state.ProxyRequest.Headers.Remove("Cookie");
        }

        // The operation allow-list authorizes the request line. A method- or URL-override
        // header would make an upstream that honours it run a different operation under
        // the attached credential, so these never travel, on any route and with no opt-out.
        foreach (var header in OverrideHeaders)
        {
            state.ProxyRequest.Headers.Remove(header);
        }

        // A _method in the query string or a form body overrides the operation after
        // the allow-list check on upstreams that honour it, exactly like the override
        // headers. On credentialed routes it is refused, not stripped: the allow-list
        // judges the request line, and the vendor must not be told a different
        // operation. Stripping would have to rewrite the body and could still miss an
        // encoding the upstream decodes; refusing fails closed.
        if (IsCredentialedRoute(context))
        {
            await RefuseMethodOverrideAsync(context, state, cancellationToken).ConfigureAwait(false);
        }

        if (state.Destination is { Definition.StripHeader: true } destination
            && PartitionSpec.TryParse(destination.Definition.Partition, out var scheme, out var argument)
            && scheme.Equals("header", StringComparison.OrdinalIgnoreCase)
            && !string.IsNullOrEmpty(argument))
        {
            state.ProxyRequest.Headers.Remove(argument);
        }
    }

    private static bool IsCallerHeaderStripOff(HttpContext context) =>
        CredProxMetadata.GetRouteMetadata(context) is { } metadata
        && metadata.TryGetValue(CredProxMetadata.CallerHeaderStrip, out var optOut)
        && string.Equals(optOut, OptOutValue, StringComparison.OrdinalIgnoreCase);

    private static bool IsCredentialedRoute(HttpContext context) =>
        CredProxMetadata.GetRouteMetadata(context) is { } metadata
        && metadata.ContainsKey(CredProxMetadata.Credential);

    // The inspection limit for a form body: small enough that reading it under the
    // aggregate reservation cannot matter, large enough for any real form.
    private const long MethodOverrideInspectionCap = 64 * 1024;

    private async Task RefuseMethodOverrideAsync(
        HttpContext context, CredProxRequestState state, CancellationToken cancellationToken)
    {
        var query = state.ProxyRequest.RequestUri?.Query;
        if (!string.IsNullOrEmpty(query) && ContainsDecodedMethodOverride(query))
        {
            await RefuseAsync(context, cancellationToken).ConfigureAwait(false);
            return;
        }
        if (state.ProxyRequest.Content is not { } content
            || !IsUrlEncoded(content.Headers.ContentType))
        {
            return; // multipart and everything else are not parsed: the residual is documented
        }
        if (!IsInspectablyEncoded(content.Headers.ContentEncoding))
        {
            // A compressed urlencoded body cannot be inspected by decoding raw bytes,
            // so a _method inside it would be missed: treat it like the over-cap case —
            // refuse while an operation allow-list applies to the caller, otherwise
            // forward unread.
            if (OperationAllowListApplies(context))
            {
                await RefuseAsync(context, cancellationToken).ConfigureAwait(false);
            }
            return;
        }
        var counter = context.RequestServices?.GetService<AggregateBodyCounter>();
        var aggregateMax = context.RequestServices?.GetService<CredProxCoreOptions>()
            ?.MaxAggregateBodyBytes ?? 0;
        var declared = content.Headers.ContentLength ?? 0;
        var limit = aggregateMax > 0
            ? Math.Min(MethodOverrideInspectionCap, aggregateMax)
            : MethodOverrideInspectionCap;
        if (declared > limit || (counter is not null && !counter.TryAdd(declared, aggregateMax)))
        {
            // Over the inspection cap, or the reservation failed: refuse while an
            // operation allow-list applies to the caller, otherwise forward.
            if (OperationAllowListApplies(context))
            {
                await RefuseAsync(context, cancellationToken).ConfigureAwait(false);
            }
            return;
        }
        try
        {
            var bytes = await ReadBoundedAsync(
                await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false),
                limit,
                cancellationToken).ConfigureAwait(false);
            if (bytes is null || ContainsDecodedMethodOverride(Encoding.UTF8.GetString(bytes)))
            {
                await RefuseAsync(context, cancellationToken).ConfigureAwait(false);
                return;
            }
            // Replay the bytes unchanged: the inspection read consumed the stream.
            // Every content header rides along except Content-Length — the replay's
            // own length replaces it — so a compressed or otherwise labelled form body
            // reaches the upstream with its labelling intact.
            state.ProxyRequest.Content = new ByteArrayContent(bytes);
            foreach (var header in content.Headers)
            {
                if (header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }
                state.ProxyRequest.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }
        finally
        {
            counter?.Release(declared);
        }
    }

    private static bool IsUrlEncoded(MediaTypeHeaderValue? contentType) =>
        contentType is not null
        && string.Equals(contentType.MediaType, "application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase);

    // Whether the body's declared encodings leave it inspectable as raw bytes: no
    // encoding, or identity only. Anything else (gzip, deflate, br, …) means the
    // bytes on the wire are not the form text, so decoding them would miss a _method.
    private static bool IsInspectablyEncoded(ICollection<string> encodings)
    {
        foreach (var encoding in encodings)
        {
            if (!string.IsNullOrWhiteSpace(encoding)
                && !encoding.Trim().Equals("identity", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }
        return true;
    }

    // Each name is decoded the way ASP.NET's query parser does — a literal '+' is a
    // space, then percent-decode, in that order — and compared to the exact name, so
    // %5Fmethod and _%6Dethod are caught and _methodology is not. The query (and the
    // urlencoded body) is split on '&' AND ';': Rack-based stacks have historically
    // split on ';', so detection fails closed on x=1;_method=DELETE even though the
    // forwarder itself sends the query through unchanged.
    private static bool ContainsDecodedMethodOverride(string raw)
    {
        foreach (var segment in raw.TrimStart('?').Split(['&', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            var separator = segment.IndexOf('=');
            var rawName = separator < 0 ? segment : segment[..separator];
            var name = Uri.UnescapeDataString(rawName.Replace('+', ' '));
            if (string.Equals(name, "_method", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    private static async Task<byte[]?> ReadBoundedAsync(
        Stream body, long limit, CancellationToken cancellationToken)
    {
        var buffer = new byte[limit];
        var filled = 0;
        while (filled < buffer.Length)
        {
            var read = await body.ReadAsync(
                buffer.AsMemory(filled), cancellationToken).ConfigureAwait(false);
            if (read <= 0)
            {
                return buffer.AsSpan(0, filled).ToArray();
            }
            filled += read;
        }
        return null; // the body reached the cap without ending: over it
    }

    private static bool OperationAllowListApplies(HttpContext context) =>
        context.Features.Get<CallerIdentity>() is { } identity
        && context.RequestServices.GetService<CallerRegistryProvider>() is { } registry
        && registry.Current.TryGet(identity.CallerId, out var definition)
        && definition.Operations.Count > 0;

    private static async Task RefuseAsync(HttpContext context, CancellationToken cancellationToken)
    {
        if (context.Features.Get<CredProxRequestState>() is { } state)
        {
            await state
                .AbortAsync(
                    StatusCodes.Status403Forbidden,
                    ProblemCodes.MethodOverride,
                    "The request carries a _method override; on a credentialed route the operation allow-list judges the request line.")
                .ConfigureAwait(false);
        }
    }
}

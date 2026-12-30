using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using CredProx;
using Microsoft.Extensions.Options;
using Yarp.ReverseProxy.Model;

/// <summary>
/// Walks a vendor's <c>rel="next"</c> links for one opted-in GET request and returns the
/// pages' items as one JSON response.
/// </summary>
/// <remarks>
/// <para>
/// The credential: CredProx attaches it to the outbound request in a request transform,
/// before this handler runs, so every follow-up is a clone of the request that fetched the
/// previous page — its headers (the credential among them) and its message options, which
/// carry the per-request state the inner handlers need: refresh-on-401 re-attaches a
/// fresh credential on a 401, and the response features (scrubbing, error normalisation,
/// metering) run on every page before it reaches this handler.
/// </para>
/// <para>
/// Fail closed: a next link that leaves the original scheme, host and port, or cannot be
/// parsed, ends the walk with a 502 problem response, and so does a walk past
/// <see cref="PaginationOptions.MaxPages"/> or <see cref="PaginationOptions.MaxBytes"/>.
/// A page that is not a 2xx JSON response is returned unchanged.
/// </para>
/// </remarks>
public sealed class PaginationHandler(
    IHttpContextAccessor httpContextAccessor,
    IOptionsMonitor<PaginationOptions> options,
    ILogger<PaginationHandler> logger,
    string clusterId) : DelegatingHandler
{
    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (request.Method != HttpMethod.Get || request.RequestUri is null || !IsOptedIn())
        {
            return await base.SendAsync(request, cancellationToken);
        }

        // The pages must be readable here; a compressed page would be passed on unmerged.
        request.Headers.AcceptEncoding.Clear();

        // What the walk creates or keeps past its use: the first page (its headers seed
        // the merged response) and the follow-up requests.
        var owned = new List<IDisposable>();
        try
        {
            return await WalkAsync(request, options.CurrentValue, owned, cancellationToken);
        }
        finally
        {
            foreach (var disposable in owned)
            {
                disposable.Dispose();
            }
        }
    }

    // One loop over the pages on purpose: each page is classified once (hand it on
    // unchanged, refuse the walk, merge and stop, or merge and follow).
    private async Task<HttpResponseMessage> WalkAsync(
        HttpRequestMessage request,
        PaginationOptions caps,
        List<IDisposable> owned,
        CancellationToken cancellationToken)
    {
        var items = new JsonArray();
        long bytes = 0;
        HttpResponseMessage? first = null;
        var current = await base.SendAsync(request, cancellationToken);
        for (var page = 1; ; page++)
        {
            var nextTarget = LinkHeader.FindNext(current.Headers);
            if ((page == 1 && nextTarget is null) || !current.IsSuccessStatusCode || !JsonBodies.IsPlainJson(current.Content))
            {
                return current; // one page, or a page this handler does not merge: unchanged
            }

            var body = await JsonBodies.ReadCappedAsync(current.Content, caps.MaxBytes - bytes, cancellationToken);
            if (body is null)
            {
                current.Dispose();
                return Refuse(request, "pagination.max_bytes_exceeded",
                    "The pages together exceed the configured byte cap.");
            }

            bytes += body.Length;
            if (ItemsOf(body, caps.ItemsProperty) is not { } pageItems)
            {
                return Rewrap(current, body); // JSON without the items array: unchanged
            }

            MoveItems(pageItems, items);

            // The next request is cloned from the one that fetched this page: after a
            // refresh-on-401 retry that is the retry, so it carries the fresh credential.
            var template = current.RequestMessage ?? request;
            if (first is null)
            {
                first = current;
                owned.Add(first);
            }
            else
            {
                current.Dispose();
            }

            if (nextTarget is null)
            {
                return Merge(first, request, caps.ItemsProperty, items);
            }

            var next = Resolve(template.RequestUri ?? request.RequestUri!, nextTarget);
            if (next is null || !IsSameOrigin(request.RequestUri!, next))
            {
                return Refuse(request, "pagination.next_link_refused",
                    "The upstream's next-page link leaves the original origin or cannot be parsed.");
            }

            if (page >= caps.MaxPages)
            {
                return Refuse(request, "pagination.max_pages_exceeded",
                    "The upstream has more pages than the configured page cap.");
            }

            var clone = ProxyRequestCloner.Clone(template, body: null);
            clone.RequestUri = next;
            owned.Add(clone);
            current = await base.SendAsync(clone, cancellationToken);
        }
    }

    private bool IsOptedIn()
    {
        var proxy = httpContextAccessor.HttpContext?.Features.Get<IReverseProxyFeature>();
        return IsTrue(proxy?.Route.Config.Metadata) || IsTrue(proxy?.Cluster?.Config.Metadata);

        static bool IsTrue(IReadOnlyDictionary<string, string>? metadata) =>
            metadata is not null
            && metadata.TryGetValue(PaginationOptions.MetadataKey, out var value)
            && bool.TryParse(value, out var on)
            && on;
    }

    private static JsonArray? ItemsOf(byte[] body, string property)
    {
        try
        {
            return JsonNode.Parse(body) is JsonObject root && root[property] is JsonArray items ? items : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static void MoveItems(JsonArray from, JsonArray to)
    {
        var nodes = from.ToArray();
        from.Clear(); // detaches the nodes so the merged array can own them
        foreach (var node in nodes)
        {
            to.Add(node);
        }
    }

    private static Uri? Resolve(Uri context, string target) =>
        Uri.TryCreate(context, target, out var next) ? next : null;

    private static bool IsSameOrigin(Uri original, Uri next) =>
        next.IsAbsoluteUri
        && string.IsNullOrEmpty(next.UserInfo)
        && Uri.Compare(original, next, UriComponents.SchemeAndServer, UriFormat.UriEscaped,
            StringComparison.OrdinalIgnoreCase) == 0;

    private static HttpResponseMessage Merge(
        HttpResponseMessage first, HttpRequestMessage request, string property, JsonArray items)
    {
        var merged = new HttpResponseMessage(first.StatusCode)
        {
            Version = first.Version,
            RequestMessage = request,
            Content = new StringContent(
                new JsonObject { [property] = items }.ToJsonString(), Encoding.UTF8, "application/json"),
        };
        foreach (var header in first.Headers)
        {
            // The merged response has no next page and is not chunk-framed by the vendor.
            if (!header.Key.Equals("Link", StringComparison.OrdinalIgnoreCase)
                && !header.Key.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
            {
                merged.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        return merged;
    }

    // A page already read is handed on as the same status, headers and bytes.
    private static HttpResponseMessage Rewrap(HttpResponseMessage page, byte[] body)
    {
        var old = page.Content;
        page.Content = JsonBodies.Replace(old, body);
        old.Dispose();
        return page;
    }

    private HttpResponseMessage Refuse(HttpRequestMessage request, string code, string title)
    {
        // Names only: the route's cluster and the refusal code, never a URL or a value.
        logger.LogWarning("Pagination refused on cluster {ClusterId}: {Code}.", clusterId, code);
        var response = CredProxProblemResponses.CreateResponse(StatusCodes.Status502BadGateway, code, title);
        response.RequestMessage = request;
        return response;
    }
}

using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Http;

namespace CredProx;

/// <summary>
/// Writes the <c>application/problem+json</c> short-circuit responses. Titles and codes
/// are static strings chosen by the
/// caller; request values, secret references and exception messages never enter the body
/// (secrets never appear in problem responses). Every problem document carries a
/// <c>type</c> distinguishing proxy failures from
/// vendor failures rewritten by the error normaliser.
/// </summary>
[Experimental("CREDPROX001")]
public static class CredProxProblemResponses
{
    /// <summary>
    /// RFC 7807 <c>type</c> of every problem the proxy itself produced. A URN
    /// not a URL: the identifier must not depend on any host being reachable.
    /// </summary>
    internal const string ProxyErrorType = "urn:credprox:errors:proxy";

    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    /// <summary>
    /// Writes the problem document for a short-circuited request straight onto the
    /// response: <c>application/problem+json</c> in the CredProx problem shape. Feature packages
    /// whose handlers answer like the core's enforcement use this so every CredProx
    /// refusal carries one body.
    /// </summary>
    /// <param name="response">The response to write.</param>
    /// <param name="statusCode">The HTTP status; already set on the response by the caller.</param>
    /// <param name="code">The stable <c>credprox.*</c> problem code.</param>
    /// <param name="title">A static human title; never a request value.</param>
    /// <param name="cancellationToken">The request cancellation token.</param>
    /// <param name="retryAfter">The <c>Retry-After</c> window; <see langword="null"/> to omit the header.</param>
    /// <param name="extensions">Static extension members of the document; never request values.</param>
    public static async ValueTask WriteAsync(
        HttpResponse response,
        int statusCode,
        string code,
        string title,
        CancellationToken cancellationToken = default,
        TimeSpan? retryAfter = null,
        IReadOnlyDictionary<string, object?>? extensions = null)
    {
        ArgumentNullException.ThrowIfNull(response);

        if (response.HasStarted)
        {
            return; // cannot rewrite; the abort flag already stopped the pipeline
        }

        response.Clear();
        response.StatusCode = statusCode;
        response.ContentType = "application/problem+json";

        if (retryAfter is { } after)
        {
            // After Clear (it wipes headers) and before the body write (it flushes them).
            response.Headers.RetryAfter = RetryAfterSeconds(after).ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        var problem = new ProblemDetails
        {
            Type = ProxyErrorType,
            Status = statusCode,
            Title = title,
            Extensions = { ["code"] = code },
        };

        if (extensions is not null)
        {
            // Structured members for machine readers (: the consent problem's
            // authorize_url). Values are static per call site — never request data.
            foreach (var (key, value) in extensions)
            {
                problem.Extensions[key] = value;
            }
        }

        await JsonSerializer
            .SerializeAsync(response.Body, problem, SerializerOptions, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Builds the same problem body as an <see cref="HttpResponseMessage"/> for the
    /// outbound pipeline (throttle 429, circuit-open 503): YARP forwards it to the
    /// caller unchanged.
    /// </summary>
    public static HttpResponseMessage CreateResponse(int statusCode, string code, string title)
    {
        ArgumentException.ThrowIfNullOrEmpty(code);
        ArgumentException.ThrowIfNullOrEmpty(title);

        var problem = new ProblemDetails
        {
            Type = ProxyErrorType,
            Status = statusCode,
            Title = title,
            Extensions = { ["code"] = code },
        };

        return new HttpResponseMessage((HttpStatusCode)statusCode)
        {
            Content = new StringContent(
                JsonSerializer.Serialize(problem, SerializerOptions),
                Encoding.UTF8,
                "application/problem+json"),
        };
    }

    /// <summary>
    /// Builds the same problem body as <see cref="CreateResponse(int, string, string)"/>
    /// with a <c>Retry-After</c> header of <paramref name="retryAfter"/>, rounded up to whole
    /// seconds and at least one second.
    /// </summary>
    public static HttpResponseMessage CreateResponse(int statusCode, string code, string title, TimeSpan retryAfter)
    {
        var response = CreateResponse(statusCode, code, title);
        response.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromSeconds(RetryAfterSeconds(retryAfter)));
        return response;
    }

    // Retry-After carries whole seconds: round up so a client never retries early, and
    // never advertise zero, which would invite an immediate retry.
    private static long RetryAfterSeconds(TimeSpan retryAfter) =>
        Math.Max(1, (long)Math.Ceiling(retryAfter.TotalSeconds));

    /// <summary>
    /// Serializes one problem document to UTF-8 bytes — the shape the error normaliser
    /// puts in place of a vendor error body. Extension values are static per call
    /// site or the vendor's own (already-scrubbed) payload.
    /// </summary>
    internal static byte[] CreateProblemBytes(
        string type,
        int statusCode,
        string title,
        Dictionary<string, object?> extensions)
    {
        ArgumentException.ThrowIfNullOrEmpty(type);
        ArgumentException.ThrowIfNullOrEmpty(title);

        var problem = new ProblemDetails
        {
            Type = type,
            Status = statusCode,
            Title = title,
        };

        foreach (var (key, value) in extensions)
        {
            problem.Extensions[key] = value;
        }

        return JsonSerializer.SerializeToUtf8Bytes(problem, SerializerOptions);
    }

    internal sealed class ProblemDetails
    {
        public string? Type { get; set; }

        public string? Title { get; set; }

        public int? Status { get; set; }

        [JsonExtensionData]
        // RFC 9457 §3.2: extension members sit at the top level of the document, not
        // under a wrapper. The attribute writes the dictionary's entries as siblings of
        // type, title and status. Call sites never name a standard member.
        public Dictionary<string, object?> Extensions { get; set; } = [];
    }
}

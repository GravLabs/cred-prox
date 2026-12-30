using System.Diagnostics.CodeAnalysis;
using System.Net.Http.Headers;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;

namespace CredProx;

/// <summary>
/// The built-in <see cref="Stage.ShapeHeaders"/> feature that keeps the response the
/// caller asks for readable by the response scrubber. The scrubber forwards a body it
/// cannot read (an encoding it cannot decode, a charset its matcher cannot read) and
/// matches only whole values; the caller chooses all three through its request headers.
/// So on a route that attaches a credential, with scrubbing on:
/// <list type="bullet">
/// <item><c>Accept-Encoding</c> keeps only codings the scrubber decodes (see
/// <see cref="ResponseBodies.IsDecodable"/>), or becomes <c>identity</c>;</item>
/// <item><c>Accept-Charset</c> keeps only charsets the matcher reads, or becomes
/// <c>utf-8</c>;</item>
/// <item><c>Range</c> and <c>If-Range</c> are removed: a fragment can cut the credential
/// in two, and fragments fetched one by one rebuild it.</item>
/// </list>
/// An absent header stays absent. <c>Accept</c> is left alone: it chooses the API's
/// representation, not a wrapper around it, and narrowing it would break binary
/// downloads; a non-text response is the scrubber's pass-through class, which
/// <c>FailClosed</c> refuses. Runs before signing, so a signature covers the narrowed
/// headers.
/// </summary>
[Experimental("CREDPROX001")]
internal sealed class ScrubbableResponseFeature : IRequestFeature
{
    private readonly CredProxScrubbingOptions _options;

    /// <summary>Creates the feature.</summary>
    /// <param name="options">The scrubbing options; nothing changes while scrubbing is off.</param>
    public ScrubbableResponseFeature(CredProxScrubbingOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <inheritdoc />
    public Stage Stage => Stage.ShapeHeaders;

    /// <inheritdoc />
    public ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (!_options.Enabled
            || context.Features.Get<CredProxRequestState>() is not { } state
            || CredProxMetadata.GetRouteMetadata(context) is not { } metadata
            || !metadata.TryGetValue(CredProxMetadata.Credential, out var credential)
            || string.IsNullOrEmpty(credential))
        {
            return ValueTask.CompletedTask; // nothing is attached here for a response to reflect
        }

        var headers = state.ProxyRequest.Headers;
        Narrow(headers, "Accept-Encoding", ResponseBodies.IsDecodable, "identity");
        Narrow(headers, "Accept-Charset", ResponseScrubFeature.IsReadableCharsetName, "utf-8");
        headers.Remove("Range");
        headers.Remove("If-Range");
        return ValueTask.CompletedTask;
    }

    /// <summary>
    /// Keeps the list members whose token <paramref name="readable"/> accepts, with their
    /// parameters, and drops the rest, <c>*</c> included: a wildcard would admit what the
    /// scrubber cannot read. When nothing is left the header carries
    /// <paramref name="fallback"/>, because an absent header would admit anything. A header
    /// with nothing to drop is left exactly as it was.
    /// </summary>
    private static void Narrow(HttpRequestHeaders headers, string name, Func<string, bool> readable, string fallback)
    {
        if (!headers.NonValidated.TryGetValues(name, out var values))
        {
            return;
        }

        var kept = new List<string>();
        var dropped = false;
        foreach (var value in values)
        {
            foreach (var member in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var parameters = member.IndexOf(';', StringComparison.Ordinal);
                var token = (parameters < 0 ? member : member[..parameters]).Trim();
                if (token.Length > 0 && token != "*" && readable(token))
                {
                    kept.Add(member);
                }
                else
                {
                    dropped = true;
                }
            }
        }

        if (!dropped && kept.Count > 0)
        {
            return;
        }

        headers.Remove(name);
        headers.TryAddWithoutValidation(name, kept.Count > 0 ? string.Join(", ", kept) : fallback);
    }
}

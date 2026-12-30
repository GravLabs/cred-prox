using System.Diagnostics.CodeAnalysis;
using System.Reflection;

namespace CredProx;

/// <summary>
/// Clones an outbound request for a retry attempt. A sent <see cref="HttpRequestMessage"/>
/// cannot be sent again, so every retry sends a clone: headers, version and the message
/// <c>Options</c> (preserving each option key's value type, so downstream handlers still
/// find their stashed state) are copied; the body comes from a buffer captured before the
/// first attempt. Shared by refresh-on-401 and the resilience adapter.
/// </summary>
[Experimental("CREDPROX001")]
public static class ProxyRequestCloner
{
    private static readonly MethodInfo SetOptionMethod =
        typeof(HttpRequestOptions).GetMethod(nameof(HttpRequestOptions.Set))!;

    /// <summary>
    /// Clones <paramref name="request"/>. When <paramref name="body"/> is not
    /// <see langword="null"/> the clone carries those bytes as its content (with the
    /// original content headers); a request without content clones content-free.
    /// </summary>
    public static HttpRequestMessage Clone(HttpRequestMessage request, byte[]? body)
    {
        ArgumentNullException.ThrowIfNull(request);

        var clone = new HttpRequestMessage(request.Method, request.RequestUri)
        {
            Version = request.Version,
            VersionPolicy = request.VersionPolicy,
        };

        foreach (var header in request.Headers)
        {
            clone.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }

        if (body is not null)
        {
            clone.Content = new ByteArrayContent(body);
            clone.Content.Headers.CopyHeadersFrom(request.Content!.Headers);
        }

        CopyOptions(request, clone);
        return clone;
    }

    /// <summary>
    /// Buffers <paramref name="content"/> so a retry can resend it, when it is re-sendable:
    /// its declared length is known and at most <paramref name="maxBytes"/>. The declared
    /// length can be wrong, so the size actually read is checked again.
    /// </summary>
    /// <param name="content">The request content to buffer.</param>
    /// <param name="maxBytes">The largest body that may be buffered.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>
    /// The body bytes, or <see langword="null"/> when the length is unknown or over
    /// <paramref name="maxBytes"/>. An unknown or over-cap declared length is refused
    /// without reading; a body that reads longer than declared has been consumed.
    /// </returns>
    public static async Task<byte[]?> TryBufferForReplayAsync(
        HttpContent content,
        long maxBytes,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);

        if (content.Headers.ContentLength is not { } declared || declared > maxBytes)
        {
            return null;
        }

        var body = await content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        return body.LongLength > maxBytes ? null : body;
    }

    private static void CopyOptions(HttpRequestMessage from, HttpRequestMessage to)
    {
        foreach (var entry in from.Options)
        {
            // Re-key with the value's runtime type so a typed TryGetValue on the clone
            // still matches; the stash the credential feature writes round-trips.
            var valueType = entry.Value?.GetType() ?? typeof(object);
            var key = Activator.CreateInstance(
                typeof(HttpRequestOptionsKey<>).MakeGenericType(valueType), entry.Key)!;
            SetOptionMethod.MakeGenericMethod(valueType).Invoke(to.Options, [key, entry.Value]);
        }
    }
}

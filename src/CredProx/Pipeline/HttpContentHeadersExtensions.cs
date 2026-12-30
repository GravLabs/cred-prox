using System.Net.Http.Headers;

namespace CredProx;

/// <summary>Carries content headers from a body onto the content that replaces it.</summary>
internal static class HttpContentHeadersExtensions
{
    /// <summary>Copies every header of <paramref name="source"/> onto <paramref name="target"/>, unvalidated.</summary>
    public static void CopyHeadersFrom(this HttpContentHeaders target, HttpContentHeaders source)
    {
        foreach (var (name, values) in source)
        {
            target.TryAddWithoutValidation(name, values);
        }
    }

    /// <summary>
    /// Copies every header except <c>Content-Length</c> and <c>Transfer-Encoding</c>: the
    /// replacement content frames its own bytes.
    /// </summary>
    public static void CopyHeadersExceptFramingFrom(this HttpContentHeaders target, HttpContentHeaders source)
    {
        foreach (var (name, values) in source)
        {
            if (!string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(name, "Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
            {
                target.TryAddWithoutValidation(name, values);
            }
        }
    }
}

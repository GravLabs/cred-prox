using System.Net.Http.Headers;

namespace CredProx;

/// <summary>
/// Builds the replacement content the metering wrappers install. The wrappers forward
/// every byte, so the original content headers, framing included, stay true and are
/// copied as they are.
/// </summary>
internal static class MeteringContent
{
    public static StreamContent Wrap(Stream body, HttpContentHeaders headers)
    {
        var replacement = new StreamContent(body);
        foreach (var (name, values) in headers)
        {
            replacement.Headers.TryAddWithoutValidation(name, values);
        }

        return replacement;
    }
}

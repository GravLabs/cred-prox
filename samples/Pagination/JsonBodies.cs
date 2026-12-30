/// <summary>
/// The body checks the sample's features share: is a body plain JSON, and read one up to
/// a byte cap.
/// </summary>
public static class JsonBodies
{
    /// <summary>
    /// True for an uncompressed <c>application/json</c> or <c>+json</c> body — the bodies
    /// these features can parse.
    /// </summary>
    public static bool IsPlainJson(HttpContent content)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (content.Headers.ContentEncoding.Count > 0)
        {
            return false;
        }

        var mediaType = content.Headers.ContentType?.MediaType;
        return mediaType is not null
            && (mediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase)
                || mediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Reads the whole body when it is at most <paramref name="maxBytes"/>; null when it
    /// is, or declares itself, larger. A body over the cap has been partly consumed.
    /// </summary>
    public static async Task<byte[]?> ReadCappedAsync(HttpContent content, long maxBytes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (content.Headers.ContentLength is { } declared && declared > maxBytes)
        {
            return null;
        }

        await using var stream = await content.ReadAsStreamAsync(cancellationToken);
        using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        int read;
        while ((read = await stream.ReadAsync(chunk, cancellationToken)) > 0)
        {
            if (buffer.Length + read > maxBytes)
            {
                return null;
            }

            buffer.Write(chunk, 0, read);
        }

        return buffer.ToArray();
    }

    /// <summary>
    /// New content carrying <paramref name="body"/> with <paramref name="original"/>'s
    /// content headers (its length excepted, which the new content sets itself).
    /// </summary>
    public static ByteArrayContent Replace(HttpContent original, byte[] body)
    {
        ArgumentNullException.ThrowIfNull(original);
        var content = new ByteArrayContent(body);
        foreach (var header in original.Headers)
        {
            if (!header.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
            {
                content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }

        return content;
    }
}


namespace CredProx;

/// <summary>
/// Places an obtained credential value on an outbound request, replacing any existing
/// value instead of duplicating it (overwritten, not duplicated
/// the same rule holds for every placement). Pure with respect to <see cref="HttpRequestMessage"/>
/// state so the semantics are testable without the YARP pipeline.
/// </summary>
/// <remarks>
/// The query rebuild normalizes pass-through parameters as a side effect: duplicate keys
/// are merged comma-separated, a literal <c>+</c> becomes <c>%20</c>, and <c>?x</c>
/// becomes <c>?x=</c>. The credential parameter itself is always replaced exactly once.
/// If a vendor proves sensitive to pass-through normalization, the query rebuild can switch to
/// append-only surgery on the raw query string.
/// </remarks>
internal static class CredentialAttacher
{
    public static void Apply(
        HttpRequestMessage request,
        CredentialLocation location,
        string name,
        string value,
        string? prefix = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentException.ThrowIfNullOrEmpty(name);
        // An empty credential is a misconfiguration, and for a BCL-known header name it is
        // worse than useless: the header store silently refuses to hold an empty value, so
        // placement would 'succeed' while nothing reaches the wire.
        // Refuse loudly at placement instead of attaching nothing silently.
        ArgumentException.ThrowIfNullOrEmpty(value);

        var content = string.IsNullOrEmpty(prefix) ? value : prefix + value;

        switch (location)
        {
            case CredentialLocation.Header:
                PlaceHeader(request, name, content);
                break;
            case CredentialLocation.Cookie:
                PlaceCookie(request, name, content);
                break;
            default:
                PlaceQuery(request, name, content);
                break;
        }
    }

    private static void PlaceHeader(HttpRequestMessage request, string name, string content)
    {
        // Remove-then-add: a caller-supplied header is replaced, not merged
        // (header hygiene: Authorization is replaced, not merged).
        try
        {
            request.Headers.Remove(name);
            request.Headers.Add(name, content);
        }
        catch (InvalidOperationException ex)
        {
            // The BCL store answers well-formed but restricted names ('Content-Length'
            // response-only names,...) with InvalidOperationException ('Misused header
            // name'). Every other placement rejection here is an ArgumentException, so
            // translate — the pipeline surfaces one documented reject type, not a raw
            // BCL type, for an operator-set header name.
            throw new ArgumentException(
                $"'{name}' cannot be used as a credential header name.",
                nameof(name),
                ex);
        }
        catch (FormatException ex)
        {
            // A parsed known name also refuses values outside its grammar with a raw
            // FormatException ('te' + "a b"); same translation, same single reject type.
            throw new ArgumentException(
                $"'{name}' cannot be used as a credential header name.",
                nameof(name),
                ex);
        }

        // Read-back probe: some well-formed, unrestricted names are BCL-parsed headers
        // ('te', 'date', 'range',...) whose stored value is re-serialized on read and
        // on the wire — the credential would silently become its parsed form. A
        // credential must reach the vendor byte-identical, so placement that
        // cannot preserve the value refuses, same reject type as above.
        if (!request.Headers.TryGetValues(name, out var stored)
            || stored.Count() != 1
            || stored.First() != content)
        {
            request.Headers.Remove(name);
            throw new ArgumentException(
                $"'{name}' is parsed by the HTTP header store and would not carry the credential verbatim.",
                nameof(name));
        }
    }

    private static void PlaceCookie(HttpRequestMessage request, string name, string content)
    {
        // The whole Cookie header is replaced, never merged: a caller-supplied Cookie
        // carries the caller's own cookies, and merging would smuggle them to the
        // vendor next to the credential (header hygiene, cookie-sized version).
        if (!IsValidCookieName(name))
        {
            throw new ArgumentException(
                $"Cookie name '{name}' is not a valid RFC 6265 cookie name.",
                nameof(name));
        }

        EnsureCookieValueSafe(content);

        request.Headers.Remove("Cookie");
        request.Headers.Add("Cookie", $"{name}={content}");
    }

    private static void PlaceQuery(HttpRequestMessage request, string name, string content)
    {
        var uri = request.RequestUri
            ?? throw new InvalidOperationException("The request has no URI to attach a query credential to.");

        // Segment-wise, like the query-key strip: every caller segment keeps its
        // place, its duplicates and its case (valueless flags included), and only
        // the segments whose decoded name matches the credential name, ignoring
        // case, are dropped before the credential segment is appended: an upstream
        // that matches names case-insensitively and takes the first value must not
        // read a caller's copy. A stray '%' is escaped once by the Uri itself;
        // nothing here re-escapes a segment except ';', which some upstreams treat
        // as a pair separator and which would otherwise smuggle a second
        // credential-named pair past the drop.
        var segments = uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries);
        var kept = new List<string>(segments.Length + 1);
        foreach (var segment in segments)
        {
            var separator = segment.IndexOf('=');
            var rawName = separator < 0 ? segment : segment[..separator];
            if (string.Equals(Uri.UnescapeDataString(rawName), name, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            kept.Add(segment.Replace(";", "%3B", StringComparison.Ordinal));
        }

        kept.Add($"{Uri.EscapeDataString(name)}={Uri.EscapeDataString(content)}");

        // UriBuilder would re-escape the query and double every '%'; the segments are
        // already caller-verbatim, so the URI is assembled from raw strings instead.
        request.RequestUri = new Uri(uri.GetLeftPart(UriPartial.Path) + '?' + string.Join('&', kept));
    }

    /// <summary>
    /// RFC 6265: a cookie name is an RFC 2616 token — no CTLs, no spaces, no
    /// tspecials. Startup validation rejects bad names; this guard backs it up for
    /// options built programmatically.
    /// </summary>
    public static bool IsValidCookieName(string name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        foreach (var c in name)
        {
            if (c <= 0x20 || c >= 0x7f || "()<>@,;:\\\"/[]?={}".IndexOf(c) >= 0)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>
    /// A credential value placed in a cookie must not be able to end the pair or the
    /// header: <c>;</c> would inject a second cookie, and CR/LF would split the request
    /// (header hygiene). NUL is rejected likewise. The
    /// guard also refuses DEL and everything above ASCII: request headers travel as
    /// Latin-1 bytes, so a non-ASCII value cannot round-trip faithfully to the vendor —
    /// refusing it beats silently maiming it. The vendor's own <c>Set-Cookie</c> path
    /// could never produce such a value (response headers decode as Latin-1); this
    /// backs up the attacher for values built programmatically.
    /// </summary>
    private static void EnsureCookieValueSafe(string value)
    {
        foreach (var c in value)
        {
            if (c is '\r' or '\n' or '\0' or ';' || c >= 0x7f)
            {
                throw new ArgumentException(
                    "A cookie credential value must be ASCII and cannot contain ';', CR, "
                    + "LF or NUL; it would inject extra cookies, split the request, or "
                    + "not survive the Latin-1 framing of request headers.",
                    nameof(value));
            }
        }
    }
}

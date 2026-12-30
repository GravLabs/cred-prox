namespace CredProx;

/// <summary>
/// The HTML sibling of the scrubber's JSON-escape view: decodes character references so a
/// credential an HTML encoder wrote as <c>&amp;#x2B;</c>, <c>&amp;#43;</c> or
/// <c>&amp;plus;</c> still matches. Encoders escape exactly the characters base64 keys
/// carry (<c>+</c>, <c>/</c>, <c>=</c>), so the raw matcher alone misses the echo.
/// </summary>
/// <remarks>
/// A reference is decoded only in its terminated form, which is what encoders write:
/// decimal <c>&amp;#D;</c> (up to seven digits), hexadecimal <c>&amp;#xH;</c> (up to six
/// digits, either case of <c>x</c> and the digits), and the named references for ASCII
/// characters below. A code point of zero, a surrogate or one past U+10FFFF, an unknown
/// name and an unterminated reference are ordinary text. Names are case-sensitive, as in
/// HTML.
/// </remarks>
internal static class HtmlReferenceView
{
    /// <summary>The longest reference decoded, <c>&amp;#x10FFFF;</c> and <c>&amp;UnderBar;</c>.</summary>
    internal const int MaxReferenceLength = 10;

    // The named references for printable ASCII and the two whitespace names. Every name an
    // encoder uses for a character a key can contain is here; the rest of HTML's table
    // names non-ASCII characters.
    private static readonly Dictionary<string, int> Named = new(StringComparer.Ordinal)
    {
        ["Tab"] = '\t', ["NewLine"] = '\n', ["excl"] = '!', ["quot"] = '"', ["QUOT"] = '"',
        ["num"] = '#', ["dollar"] = '$', ["percnt"] = '%', ["amp"] = '&', ["AMP"] = '&',
        ["apos"] = '\'', ["lpar"] = '(', ["rpar"] = ')', ["ast"] = '*', ["midast"] = '*',
        ["plus"] = '+', ["comma"] = ',', ["period"] = '.', ["sol"] = '/', ["colon"] = ':',
        ["semi"] = ';', ["lt"] = '<', ["LT"] = '<', ["equals"] = '=', ["gt"] = '>', ["GT"] = '>',
        ["quest"] = '?', ["commat"] = '@', ["lsqb"] = '[', ["lbrack"] = '[', ["bsol"] = '\\',
        ["rsqb"] = ']', ["rbrack"] = ']', ["Hat"] = '^', ["lowbar"] = '_', ["UnderBar"] = '_',
        ["grave"] = '`', ["lcub"] = '{', ["lbrace"] = '{', ["verbar"] = '|', ["vert"] = '|',
        ["rcub"] = '}', ["rbrace"] = '}',
    };

    /// <summary>
    /// Whether the window holds a reference worth building a view for. Without one the
    /// view would equal the window, and the plain matcher already finds every match.
    /// </summary>
    internal static bool Contains(ReadOnlySpan<byte> window)
    {
        for (var i = window.IndexOf((byte)'&'); i >= 0 && i < window.Length; i++)
        {
            if (window[i] == (byte)'&' && TryDecode(window, i, out _, out _))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Decodes the references in <paramref name="pending"/> into <paramref name="view"/>,
    /// recording for every view byte the window offset of the source unit that produced
    /// it: raw bytes map to themselves, and a reference maps its decoded bytes to the
    /// offset of its <c>&amp;</c>. A reference is never shorter than its UTF-8 encoding,
    /// so the view never exceeds the window.
    /// </summary>
    /// <returns>The view length.</returns>
    internal static int Build(ReadOnlySpan<byte> pending, byte[] view, int[] map)
    {
        var viewLength = 0;
        var i = 0;
        while (i < pending.Length)
        {
            if (pending[i] == (byte)'&' && TryDecode(pending, i, out var codePoint, out var length))
            {
                var written = SecretScrubber.WriteUtf8(view.AsSpan(viewLength), codePoint);
                map.AsSpan(viewLength, written).Fill(i);
                viewLength += written;
                i += length;
                continue;
            }

            view[viewLength] = pending[i];
            map[viewLength] = i;
            viewLength++;
            i++;
        }

        return viewLength;
    }

    /// <summary>
    /// Start of a trailing reference that is not terminated yet and could still decode
    /// once more bytes arrive: an <c>&amp;</c> followed only by name or number characters,
    /// shorter than <see cref="MaxReferenceLength"/>. -1 when the tail is decided.
    /// </summary>
    internal static int PartialReferenceStart(ReadOnlySpan<byte> pending, int end)
    {
        for (var start = Math.Max(end - (MaxReferenceLength - 1), 0); start < end; start++)
        {
            if (pending[start] != (byte)'&')
            {
                continue;
            }

            var open = true;
            for (var k = start + 1; open && k < end; k++)
            {
                open = pending[k] == (byte)'#' || IsAsciiLetterOrDigit(pending[k]);
            }

            if (open)
            {
                return start;
            }
        }

        return -1;
    }

    private static bool TryDecode(ReadOnlySpan<byte> source, int start, out int codePoint, out int length)
    {
        codePoint = 0;
        length = 0;
        var limit = Math.Min(source.Length, start + MaxReferenceLength);
        var semicolon = -1;
        for (var k = start + 1; k < limit; k++)
        {
            if (source[k] == (byte)';')
            {
                semicolon = k;
                break;
            }
        }

        if (semicolon < start + 2)
        {
            return false; // unterminated, or "&;"
        }

        var body = source[(start + 1)..semicolon];
        if (body[0] == (byte)'#')
        {
            codePoint = ParseNumber(body[1..]);
        }
        else if (IsName(body))
        {
            Span<char> name = stackalloc char[body.Length];
            for (var k = 0; k < body.Length; k++)
            {
                name[k] = (char)body[k];
            }

            codePoint = Named.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(name, out var named) ? named : -1;
        }
        else
        {
            codePoint = -1;
        }

        if (codePoint is <= 0 or > 0x10FFFF or (>= 0xD800 and <= 0xDFFF))
        {
            return false;
        }

        length = semicolon - start + 1;
        return true;
    }

    // Decimal digits, or 'x'/'X' and hex digits; -1 for anything else or an empty number.
    private static int ParseNumber(ReadOnlySpan<byte> digits)
    {
        var hex = digits.Length > 0 && (digits[0] | 0x20) == 'x';
        if (hex)
        {
            digits = digits[1..];
        }

        if (digits.Length == 0 || digits.Length > (hex ? 6 : 7))
        {
            return -1;
        }

        var value = 0;
        foreach (var digit in digits)
        {
            int next;
            if (digit is >= (byte)'0' and <= (byte)'9')
            {
                next = digit - '0';
            }
            else if (hex && (digit | 0x20) is >= 'a' and <= 'f')
            {
                next = (digit | 0x20) - 'a' + 10;
            }
            else
            {
                return -1;
            }

            value = (value * (hex ? 16 : 10)) + next;
        }

        return value;
    }

    private static bool IsName(ReadOnlySpan<byte> body)
    {
        foreach (var b in body)
        {
            if (!IsAsciiLetterOrDigit(b))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsAsciiLetterOrDigit(byte value) =>
        value is >= (byte)'0' and <= (byte)'9' or >= (byte)'a' and <= (byte)'z' or >= (byte)'A' and <= (byte)'Z';
}

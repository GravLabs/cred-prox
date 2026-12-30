namespace CredProx;

/// <summary>
/// The encoding a vendor may have run an echoed credential through, which the scrubber
/// reads back through before matching: chosen from the response's media type.
/// </summary>
internal enum EchoEscaping
{
    /// <summary>Raw bytes only.</summary>
    None,

    /// <summary>JSON string escapes: <c>\uXXXX</c> and the short escapes.</summary>
    Json,

    /// <summary>HTML and XML character references: <c>&amp;#43;</c>, <c>&amp;#x2B;</c>, <c>&amp;plus;</c>.</summary>
    Html,
}

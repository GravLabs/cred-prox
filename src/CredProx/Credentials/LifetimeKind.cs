namespace CredProx;

/// <summary>What a vendor's <c>expires_in</c> value turned out to be; see
/// <see cref="VendorLifetime.Classify"/>.</summary>
internal enum LifetimeKind
{
    /// <summary>JSON null, a boolean, an object or an array: treated as not stated.</summary>
    Absent,

    /// <summary>The empty string: a vendor that stated nothing.</summary>
    Empty,

    /// <summary>A finite value above zero.</summary>
    Positive,

    /// <summary>Zero (some IdPs send it to mean "no stated expiry").</summary>
    Zero,

    /// <summary>A finite value below zero.</summary>
    Negative,

    /// <summary>Infinity or NaN, as a number or a string.</summary>
    NonFinite,

    /// <summary>A string that parses only with thousands grouping ("1,000").</summary>
    Grouped,

    /// <summary>Any other non-empty string outside the JSON-number grammar.</summary>
    Invalid,
}

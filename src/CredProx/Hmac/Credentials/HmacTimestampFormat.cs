using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>Timestamp formats for the <c>timestamp</c> component and timestamp header.</summary>
[Experimental("CREDPROX001")]
public enum HmacTimestampFormat
{
    /// <summary>Unix seconds.</summary>
    UnixSeconds,

    /// <summary>ISO 8601 round-trip UTC.</summary>
    Iso8601Utc,
}

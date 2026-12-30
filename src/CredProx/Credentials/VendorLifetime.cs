using System.Globalization;
using System.Text.Json;

namespace CredProx;

/// <summary>
/// The one token-lifetime rule every token provider follows (RFC 6749 §5.1: <c>expires_in</c>
/// is recommended and counts seconds). Absent means the configured DefaultLifetime, silently.
/// Zero and the empty string mean the same, with one warning per credential, because some
/// IdPs send them for "no stated expiry". Negative, non-finite, thousands-grouped and other
/// non-numeric values are protocol violations and reject the response. Anything over
/// 24 hours, relative or absolute, is capped at 24 hours with one warning per credential.
/// This type classifies the value, applies the cap and builds the rejection; each provider
/// logs its own warnings.
/// </summary>
internal static class VendorLifetime
{
    /// <summary>The upper cap on any vendor-stated lifetime. An early refresh only re-mints,
    /// so caching less than the vendor asked for is safe; caching more (a days-long
    /// <c>expires_in</c>) keeps a token CredProx cannot bound.</summary>
    internal static readonly TimeSpan MaxLifetime = TimeSpan.FromHours(24);

    /// <summary>
    /// Classifies <paramref name="element"/>. A string parses with the canonical JSON-number
    /// grammar only (<see cref="NumberStyles.Float"/>, invariant culture), so the cached
    /// lifetime never depends on the host culture; a value that parses only with thousands
    /// grouping is <see cref="LifetimeKind.Grouped"/>. <c>Seconds</c> carries the parsed value
    /// for the numeric kinds and is NaN otherwise. A JSON number outside the double grammar
    /// throws <see cref="FormatException"/>, which providers report as a malformed response.
    /// </summary>
    internal static (LifetimeKind Kind, double Seconds) Classify(JsonElement element)
    {
        double value;
        switch (element.ValueKind)
        {
            case JsonValueKind.Number:
                value = element.GetDouble();
                break;
            case JsonValueKind.String:
                var text = element.GetString();
                if (string.IsNullOrEmpty(text))
                {
                    return (LifetimeKind.Empty, double.NaN);
                }

                if (!double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out value))
                {
                    return (IsGroupedNumber(text) ? LifetimeKind.Grouped : LifetimeKind.Invalid, double.NaN);
                }

                break;
            default:
                return (LifetimeKind.Absent, double.NaN);
        }

        // RFC 6749 counts seconds: Infinity and NaN are not lifetimes.
        if (!double.IsFinite(value))
        {
            return (LifetimeKind.NonFinite, value);
        }

        return value < 0 ? (LifetimeKind.Negative, value)
            : value == 0 ? (LifetimeKind.Zero, value)
            : (LifetimeKind.Positive, value);
    }

    /// <summary>
    /// Converts positive <paramref name="seconds"/> to a lifetime no longer than
    /// <see cref="MaxLifetime"/>. The comparison is on the seconds, so a value too large for a
    /// <see cref="TimeSpan"/> (1e12, 1e300) is capped instead of overflowing.
    /// </summary>
    internal static TimeSpan Cap(double seconds, out bool capped)
    {
        capped = seconds > MaxLifetime.TotalSeconds;
        return capped ? MaxLifetime : TimeSpan.FromSeconds(seconds);
    }

    /// <summary>
    /// Caps an absolute <paramref name="expiresAt"/> at <paramref name="now"/> plus
    /// <see cref="MaxLifetime"/>, for sources that state an expiry instant rather than a
    /// lifetime.
    /// </summary>
    internal static DateTimeOffset CapAbsolute(DateTimeOffset expiresAt, DateTimeOffset now, out bool capped)
    {
        capped = expiresAt - now > MaxLifetime;
        return capped ? now + MaxLifetime : expiresAt;
    }

    /// <summary>
    /// The rejection for a kind the rule refuses (grouped, other invalid strings, non-finite
    /// and negative values), or null for a kind it accepts. <paramref name="subject"/> starts
    /// the message and <paramref name="field"/> is the response field as configured; the
    /// message names the field and the credential id, never the value or the token.
    /// </summary>
    internal static InvalidOperationException? Rejection(LifetimeKind kind, string subject, string field) => kind switch
    {
        LifetimeKind.Grouped => new InvalidExpiresInRejectedException(
            $"{subject} returned a thousands-grouped '{field}' value; the token response was rejected."),
        LifetimeKind.Invalid => new InvalidExpiresInRejectedException(
            $"{subject} returned an unusable '{field}' string; the token response was rejected."),
        LifetimeKind.NonFinite => new InvalidExpiresInRejectedException(
            $"{subject} returned a non-finite '{field}' value; the token response was rejected."),
        LifetimeKind.Negative => new NegativeExpiresInRejectedException(
            $"{subject} returned a negative '{field}' value; the token response was rejected."),
        _ => null,
    };

    private static bool IsGroupedNumber(string text) =>
        double.TryParse(text, NumberStyles.Float | NumberStyles.AllowThousands, CultureInfo.InvariantCulture, out _);
}

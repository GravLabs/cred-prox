namespace CredProx;

/// <summary>
/// The one rule for TimeSpan configuration values. <see cref="TimeSpan"/> parses a bare
/// number as whole days, so <c>"60"</c> means 60 days, not the seconds or minutes a reader
/// expects. A value without a <c>:</c> or <c>.</c> is therefore refused as ambiguous.
/// </summary>
internal static class TimeSpanValues
{
    /// <summary>The refusal's advice, shared so every TimeSpan setting is worded the same way.</summary>
    internal const string AmbiguousAdvice =
        "which is ambiguous (a bare number is read as days): write it as a TimeSpan such as 00:01:00, or 1.00:00:00 for one day.";

    /// <summary>Whether <paramref name="value"/> is a bare, optionally signed, whole number.</summary>
    internal static bool IsBareNumber(string value)
    {
        var digits = value.Trim().TrimStart('+', '-');
        return digits.Length > 0 && digits.All(char.IsAsciiDigit);
    }

    /// <summary>Whether a property of <paramref name="type"/> is bound from a TimeSpan string.</summary>
    internal static bool IsTimeSpan(Type type) => (Nullable.GetUnderlyingType(type) ?? type) == typeof(TimeSpan);
}

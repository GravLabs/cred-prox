namespace CredProx;

/// <summary>The key table committed with one generation.</summary>
/// <param name="Entries">Every accepted key, across all callers.</param>
internal sealed record CallerKeyTable(IReadOnlyList<CallerKeyEntry> Entries);

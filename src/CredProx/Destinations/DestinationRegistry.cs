using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// The bound <c>CredProx:Destinations</c> section, keyed by name. Built once by
/// <see cref="DestinationBinder"/> at startup; the request pipeline looks entries up by
/// the route metadata reference <c>CredProx.Destination</c>.
/// </summary>
[Experimental("CREDPROX001")]
internal sealed class DestinationRegistry
{
    private readonly Dictionary<string, DestinationEntry> _entries;

    internal DestinationRegistry(Dictionary<string, DestinationEntry> entries)
    {
        _entries = entries;
    }

    /// <summary>The configured destination names.</summary>
    public IEnumerable<string> Names => _entries.Keys.Order(StringComparer.OrdinalIgnoreCase);

    /// <summary>Looks up a destination by name (case-insensitive, like configuration keys).</summary>
    /// <param name="name">The destination name from route metadata.</param>
    /// <param name="entry">The entry when found.</param>
    /// <returns><see langword="true"/> when the name is configured.</returns>
    public bool TryGet(string name, [NotNullWhen(true)] out DestinationEntry? entry) =>
        _entries.TryGetValue(name, out entry);

    /// <summary>
    /// Looks up a destination, failing with a clear message when the name is not configured
    /// (a metadata reference that survived startup validation).
    /// </summary>
    /// <param name="name">The destination name from route metadata.</param>
    /// <exception cref="InvalidOperationException">No destination has that name.</exception>
    public DestinationEntry Get(string name)
    {
        ArgumentNullException.ThrowIfNull(name);

        return TryGet(name, out var entry)
            ? entry
            : throw new InvalidOperationException(
                $"The destination '{name}' is not configured under CredProx:Destinations.");
    }
}

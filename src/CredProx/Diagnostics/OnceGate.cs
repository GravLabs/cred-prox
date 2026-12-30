using System.Collections.Concurrent;

namespace CredProx;

/// <summary>
/// Lets a warning through once per key for the lifetime of its owner, so a misbehaving
/// vendor or route is reported loudly once and not on every request. Thread-safe.
/// </summary>
internal sealed class OnceGate
{
    private readonly ConcurrentDictionary<string, byte> _seen = new(StringComparer.Ordinal);

    /// <summary>True the first time <paramref name="key"/> is seen, false afterwards.</summary>
    internal bool First(string key) => _seen.TryAdd(key, 0);
}

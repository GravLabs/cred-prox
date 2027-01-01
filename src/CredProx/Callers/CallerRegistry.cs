using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Configuration;

namespace CredProx;

/// <summary>
/// The bound set of callers, keyed by caller id case-insensitively — the
/// config key is the identity. Resolved per request through the live provider, so a
/// reload that adds or revokes a caller takes effect without a restart. Each
/// generation also freezes the token client id listing its bind accepted: a
/// reload the validators refused changes nothing this generation reports, so a
/// client id cannot be retargeted by an edit the registry never accepted.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CallerRegistry
{
    private readonly Dictionary<string, CallerDefinition> _callers;
    private readonly Dictionary<string, IReadOnlyList<string>> _tokenClientIds;

    /// <summary>
    /// Creates the registry with no token-to-caller listing: it maps no caller token
    /// so every caller in the set has empty listings and admits no caller token —
    /// only the caller-id lookup works. A registry that answers tokens uses the
    /// overload that also takes the bound client-id listings.
    /// </summary>
    /// <param name="callers">The bound callers, keyed by caller id.</param>
    public CallerRegistry(IReadOnlyDictionary<string, CallerDefinition> callers)
        : this(callers, null)
    {
    }

    /// <summary>Creates the registry.</summary>
    /// <param name="callers">The bound callers, keyed by caller id.</param>
    /// <param name="tokenClientIds">
    /// The accepted token client ids per caller, frozen into this generation
    /// <see langword="null"/> reports empty listings for every caller.
    /// </param>
    public CallerRegistry(
        IReadOnlyDictionary<string, CallerDefinition> callers,
        IReadOnlyDictionary<string, IReadOnlyList<string>>? tokenClientIds)
    {
        ArgumentNullException.ThrowIfNull(callers);
        _callers = new Dictionary<string, CallerDefinition>(callers, StringComparer.OrdinalIgnoreCase);
        _tokenClientIds = tokenClientIds is null
            ? new Dictionary<string, IReadOnlyList<string>>(StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, IReadOnlyList<string>>(tokenClientIds, StringComparer.OrdinalIgnoreCase);
    }

    private readonly Dictionary<string, IConfigurationSection> _validatedSections = new(StringComparer.Ordinal);

    /// <summary>
    /// The configuration sections this generation was validated and bound from, keyed by
    /// caller id. Contributors build from these, never from live configuration: a refused
    /// or never-accepted rebind cannot put its keys into the table.
    /// </summary>
    internal IReadOnlyDictionary<string, IConfigurationSection> ValidatedSections => _validatedSections;

    internal void SetValidatedSections(IReadOnlyDictionary<string, IConfigurationSection> sections)
    {
        foreach (var pair in sections)
        {
            _validatedSections[pair.Key] = pair.Value;
        }
    }

    /// <summary>The number of configured callers.</summary>
    public int Count => _callers.Count;

    /// <summary>The configured caller ids.</summary>
    public IEnumerable<string> CallerIds => _callers.Keys;

    /// <summary>Looks up a caller by id.</summary>
    /// <param name="callerId">The caller id to find.</param>
    /// <param name="definition">The caller when found.</param>
    /// <returns><see langword="true"/> when the caller is configured.</returns>
    public bool TryGet(string callerId, [NotNullWhen(true)] out CallerDefinition? definition) =>
        _callers.TryGetValue(callerId, out definition);

    /// <summary>Looks up a caller by id.</summary>
    /// <param name="callerId">The caller id to find.</param>
    /// <exception cref="KeyNotFoundException">The caller is not configured.</exception>
    public CallerDefinition Get(string callerId) => _callers[callerId];

    /// <summary>
    /// The token client ids frozen into this generation for a caller — the listing
    /// its bind accepted. A caller with no listing, or a registry built without
    /// frozen listings, yields the empty list.
    /// </summary>
    /// <param name="callerId">The caller id to look up.</param>
    public IReadOnlyList<string> GetTokenClientIds(string callerId) =>
        _tokenClientIds.TryGetValue(callerId, out var ids) ? ids : [];
}

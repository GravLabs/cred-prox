namespace CredProx;

/// <summary>
/// The per-caller model allow-list under the package's own top-level
/// <c>CredProxAI:Models</c> section (never under <c>CredProx:</c>, which refuses unknown
/// keys; environment variables are <c>CredProxAI__Models__…</c>). A caller's list names
/// the models it may ask for: exact, case-sensitive names, or a name with a trailing
/// <c>*</c> for a prefix. A caller with no list is refused while the route enforces
/// models unless <see cref="UnlistedCallers"/> says otherwise.
/// </summary>
public sealed class AiModelsOptions
{
    /// <summary>Per-caller model lists, keyed by caller id.</summary>
    public Dictionary<string, string[]> Callers { get; set; } = new(StringComparer.Ordinal);

    /// <summary>What a caller with no list does on an enforcing route. Default: Refuse.</summary>
    public UnlistedCallersMode UnlistedCallers { get; set; } = UnlistedCallersMode.Refuse;

    /// <summary>
    /// The inspection cap for the request body the allow-list reads, in bytes. A body
    /// over the cap is refused fail-closed; the aggregate body bound rides the measured
    /// hand-off on top of this.
    /// </summary>
    public long MaxInspectionBytes { get; set; } = 1024 * 1024;
}


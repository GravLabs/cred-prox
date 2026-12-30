using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// A configured caller: its identity, its operation allow-list (an empty list means every
/// operation is allowed — the allow-list is opt-in per caller) and its request budget
/// (<see langword="null"/> means unlimited, also opt-in). Authentication
/// material — caller keys and token client ids under <c>CredProx:Callers</c> — is
/// validated by the layer that owns the path: caller keys by the core, caller tokens
/// by <c>CredProx.Identity</c>.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CallerDefinition
{
    /// <summary>Creates a caller definition.</summary>
    /// <param name="callerId">The configured caller id (the config key).</param>
    /// <param name="operations">The operation allow-list entries; empty means unrestricted.</param>
    /// <param name="limits">The request budget; <see langword="null"/> for unlimited.</param>
    public CallerDefinition(
        string callerId,
        IReadOnlyList<CallerOperationRule> operations,
        CallerLimits? limits = null)
        : this(callerId, operations, limits, null)
    {
    }

    /// <summary>Creates a caller definition, opting it into one query-parameter key name.</summary>
    /// <param name="callerId">The configured caller id (the config key).</param>
    /// <param name="operations">The operation allow-list entries; empty means unrestricted.</param>
    /// <param name="limits">The request budget; <see langword="null"/> for unlimited.</param>
    /// <param name="queryParameterName">
    /// The one query parameter this caller may present its API key in
    /// <see langword="null"/> means the header path only.
    /// </param>
    public CallerDefinition(
        string callerId,
        IReadOnlyList<CallerOperationRule> operations,
        CallerLimits? limits,
        string? queryParameterName)
    {
        ArgumentException.ThrowIfNullOrEmpty(callerId);
        ArgumentNullException.ThrowIfNull(operations);

        CallerId = callerId;
        Operations = operations;
        Limits = limits;
        QueryParameterName = queryParameterName;
    }

    /// <summary>The configured caller id; also the value the <c>caller:</c> partition source yields.</summary>
    public string CallerId { get; }

    /// <summary>The operation allow-list; empty means every operation is allowed.</summary>
    public IReadOnlyList<CallerOperationRule> Operations { get; }

    /// <summary>The caller's request budget; <see langword="null"/> means unlimited.</summary>
    public CallerLimits? Limits { get; }

    /// <summary>
    /// The exact name of the one query parameter this caller may present its caller API
    /// key in (<c>QueryParameterName</c>); <see langword="null"/> when the caller
    /// takes the key from the configured header only. A URL-borne key is weaker than the
    /// header — URLs reach proxy and server logs — so it is an opt-in per caller, meant
    /// for clients that cannot send headers. Where set, the parameter is removed from
    /// the outbound URL before forwarding and CredProx never writes its value to a log
    /// (the URL itself remains subject to the host's own request logging).
    /// </summary>
    public string? QueryParameterName { get; }
}

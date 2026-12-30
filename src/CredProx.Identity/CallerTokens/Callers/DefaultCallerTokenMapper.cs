using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security.Claims;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;

namespace CredProx;

/// <summary>
/// The built-in <see cref="ICallerTokenMapper"/>: the client id is the first
/// non-empty claim among <see cref="CallerTokenOptions.ClientClaimNames"/> (<c>azp</c>
/// then <c>appid</c>), matched case-insensitively against the
/// <c>CredProx:Callers:&lt;id&gt;:TokenClientIds</c> listing frozen into the serving
/// registry generation — this package owns that key; the core binds the accepted
/// listing, the config file says which client ids belong to each; the token's key id is
/// <c>token:&lt;uti&gt;</c> (<c>jti</c> second, <c>token:unknown</c> when the token
/// carries neither id claim); scopes are all values of the first present claim type
/// among <see cref="CallerTokenOptions.ScopeClaimNames"/> (<c>roles</c> then
/// <c>scp</c>). No client claim, an unlisted client id, or no caller listing it maps to
/// nothing: a valid token from an app nobody configured is not a caller. Token freshness
/// (<see cref="CallerTokenOptions.MaxTokenAge"/>) is enforced by the caller-authentication
/// stage <em>before</em> this mapper runs, so replacing the mapper cannot
/// drop the bound; that limit is read at startup and changing it requires a restart.
/// The serving registry generation is read per call, and it carries the client-id
/// listing its bind accepted: an added client id takes effect on the reload that
/// accepts it, and a rebind the validators refused retargets nothing. Caller tokens
/// require named rules: a token
/// gets exactly the operations its roles name; a caller without named rules admits no
/// token.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class DefaultCallerTokenMapper : ICallerTokenMapper
{
    private const string UnknownKeyId = "token:unknown";

    private readonly CallerRegistryProvider _registryProvider;
    private readonly CallerTokenOptions _options;

    /// <summary>Creates the mapper.</summary>
    /// <param name="registryProvider">
    /// The live caller registry naming the callers. The client-id listing comes from
    /// the generation it serves — the one the validators accepted — never from live
    /// configuration a refused rebind left behind.
    /// </param>
    /// <param name="options">The CredProx-side token options (claim-name lists).</param>
    public DefaultCallerTokenMapper(
        CallerRegistryProvider registryProvider,
        CallerTokenOptions options)
    {
        ArgumentNullException.ThrowIfNull(registryProvider);
        ArgumentNullException.ThrowIfNull(options);
        _registryProvider = registryProvider;
        _options = options;
    }

    /// <summary>
    /// Creates the mapper. Kept as an overload so existing hosts keep compiling: the
    /// configuration argument is ignored, because the accepted client-id listing
    /// comes from the serving registry generation the validators bound — reading it
    /// from live configuration would retarget a caller through a rebind the
    /// validators refused. New code should call the two-argument constructor.
    /// </summary>
    /// <param name="registryProvider">
    /// The live caller registry naming the callers.
    /// </param>
    /// <param name="options">The CredProx-side token options (claim-name lists).</param>
    /// <param name="configuration">Ignored; present only for source compatibility.</param>
    [Obsolete(
        "Use DefaultCallerTokenMapper(CallerRegistryProvider, CallerTokenOptions) instead; "
        + "this overload ignores the configuration argument.")]
    public DefaultCallerTokenMapper(
        CallerRegistryProvider registryProvider,
        CallerTokenOptions options,
        IConfiguration configuration)
        : this(registryProvider, options)
    {
    }

    /// <inheritdoc />
    public CallerTokenMapping? MapToken(ClaimsPrincipal principal)
    {
        ArgumentNullException.ThrowIfNull(principal);

        var clientId = FirstClaimValue(principal, _options.ClientClaimNames);
        if (clientId is null)
        {
            return null;
        }

        var registry = _registryProvider.Current;
        foreach (var callerId in registry.CallerIds)
        {
            if (!registry.TryGet(callerId, out var definition))
            {
                continue;
            }

            if (!registry.GetTokenClientIds(callerId)
                    .Any(id => string.Equals(id, clientId, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            var tokenId = FirstClaimValue(principal, ["uti", "jti"]);
            var keyId = tokenId is null ? UnknownKeyId : "token:" + tokenId;
            // The matched client id rides on the identity so audit records caller id
            // client id and token id — never the token itself.
            return new CallerTokenMapping(
                new CallerIdentity(definition.CallerId, keyId, clientId),
                ReadScopes(principal));
        }

        return null;
    }

    // First claim among the configured names with a non-empty value; a present-but-empty
    // claim never matches (a client id of "" must not map to whoever lists "").
    private static string? FirstClaimValue(ClaimsPrincipal principal, IReadOnlyList<string> claimNames)
    {
        foreach (var name in claimNames)
        {
            var value = principal.FindFirst(name)?.Value;
            if (!string.IsNullOrEmpty(value))
            {
                return value;
            }
        }

        return null;
    }

    // The first PRESENT scope claim type contributes all of its values; later names are
    // never consulted. Delegated scope claim types (scp, scope) go first whatever their
    // configured position: Entra puts the signed-in user's app roles in "roles" on a
    // delegated token next to "scp", and those roles must not stand in for (or widen) the
    // scopes the client application was consented. Within each kind the configured order holds.
    private IReadOnlySet<string> ReadScopes(ClaimsPrincipal principal) =>
        ReadFirstPresent(principal, delegated: true) ?? ReadFirstPresent(principal, delegated: false)
        ?? new HashSet<string>(StringComparer.Ordinal);

    private HashSet<string>? ReadFirstPresent(ClaimsPrincipal principal, bool delegated)
    {
        foreach (var name in _options.ScopeClaimNames)
        {
            var spaceDelimited = IsSpaceDelimitedScopeClaim(name);
            if (spaceDelimited != delegated || !principal.HasClaim(c => c.Type == name))
            {
                continue;
            }

            var scopes = new HashSet<string>(StringComparer.Ordinal);
            foreach (var claim in principal.FindAll(name))
            {
                if (!spaceDelimited)
                {
                    // Role names may contain spaces ("Billing Admin"); splitting them
                    // would grant "Admin".
                    scopes.Add(claim.Value);
                    continue;
                }

                // Entra and RFC 8693 deliver space-separated scope lists in one claim.
                foreach (var scope in claim.Value.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    scopes.Add(scope);
                }
            }

            return scopes;
        }

        return null;
    }

    // Only the OAuth scope claim types carry a space-delimited list; .NET may map
    // "scp" to the long URI form.
    private static bool IsSpaceDelimitedScopeClaim(string claimType) =>
        string.Equals(claimType, "scp", StringComparison.Ordinal)
        || string.Equals(claimType, "scope", StringComparison.Ordinal)
        || string.Equals(claimType, "http://schemas.microsoft.com/identity/claims/scope", StringComparison.Ordinal);
}

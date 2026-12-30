using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// One operation-allow-list entry of a caller: which route (any when
/// omitted), which methods (any when empty) and which path patterns (any when empty) the
/// caller may use, optionally gated by a scope <see cref="CallerOperationRule.Name"/>
/// Patterns are matched against the decoded request path; <c>*</c> matches
/// exactly one path segment, a trailing <c>**</c> matches the remaining segments (zero or
/// more). Matching is ordinal and case-sensitive — the strictest reading, so case tricks
/// and homoglyphs simply do not match. Routing above this list is case-insensitive, so a
/// case-flipped path still reaches its route — and matches no rule here, so it is refused
/// (the asymmetry fails closed; spell patterns exactly as the route serves them). Matrix
/// parameters (<c>;p=1</c>) ride their segment: the list matches the server's normalised
/// decoded path while the vendor receives the path as it arrived — a vendor that interprets
/// or strips parameters sees a different resource than the one authorized; dot-segment
/// escapes are normalised away before matching, so the difference is presentation, not
/// bypass.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CallerOperationRule
{
    /// <summary>Creates one allow-list entry.</summary>
    /// <param name="route">The route id this entry applies to; <see langword="null"/> for any route.</param>
    /// <param name="methods">The admitted HTTP methods; empty for any.</param>
    /// <param name="pathPatterns">The admitted path patterns; empty for any path.</param>
    /// <param name="name">
    /// The scope name of this entry: on a request carrying a scope set
    /// (a caller token's <c>roles</c>/<c>scp</c>) only named entries run, and only when
    /// their name is among the request's scopes. <see langword="null"/> means the entry
    /// admits keys but never a token — name your rules to give an agent caller scopes.
    /// </param>
    public CallerOperationRule(
        string? route,
        IReadOnlyCollection<string> methods,
        IReadOnlyCollection<string> pathPatterns,
        string? name = null)
    {
        Route = string.IsNullOrEmpty(route) ? null : route;
        Methods = new HashSet<string>(methods ?? [], StringComparer.Ordinal);
        PathPatterns = (pathPatterns ?? []).ToArray();
        Name = string.IsNullOrEmpty(name) ? null : name;
    }

    /// <summary>The route id this entry applies to; <see langword="null"/> for any route.</summary>
    public string? Route { get; }

    /// <summary>The admitted HTTP methods (ordinal); empty for any.</summary>
    public IReadOnlySet<string> Methods { get; }

    /// <summary>The admitted path patterns; empty for any path.</summary>
    public IReadOnlyList<string> PathPatterns { get; }

    /// <summary>
    /// The scope name of this entry, compared ordinal to the request's
    /// scope set; <see langword="null"/> for an unnamed entry, which no token request
    /// can match (the caller-key path ignores it). <see cref="Matches"/> ignores it —
    /// the allow-list stage applies it.
    /// </summary>
    public string? Name { get; }

    /// <summary>Whether this entry admits the given operation.</summary>
    /// <param name="routeId">The matched route id.</param>
    /// <param name="method">The request method.</param>
    /// <param name="decodedPath">The decoded, PathBase-stripped request path.</param>
    public bool Matches(string? routeId, string method, string decodedPath)
    {
        if (Route is not null && !string.Equals(Route, routeId, StringComparison.Ordinal))
        {
            return false;
        }

        if (Methods.Count > 0 && !Methods.Contains(method))
        {
            return false;
        }

        if (PathPatterns.Count > 0 && !PathPatterns.Any(p => CredProx.PathPatterns.Matches(decodedPath, p)))
        {
            return false;
        }

        return true;
    }
}

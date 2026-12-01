using System.Net.Http;

namespace CredProx;

/// <summary>
/// The ONE copy of the redirect-refusal decision shared by the three redirect guards —
/// <c>CredProxRedirectGuard</c>, <c>IdentityRedirectGuard</c> and
/// <c>CallerTokenRedirectGuard</c> (the three guards were
/// byte-identical logic in three hosts, so drift is now structurally impossible — each
/// guard keeps its name, its handler role and its own refusal wording, and asks this
/// checker whether the exchange ended somewhere other than the configured address).
/// The per-host deployment stories live on the guards themselves; the enforcement terms
/// and their recorded exceptions live here.
/// Two terms are enforced here: the in-place rewrite is refused; a response with no stamp
/// is accepted on that term alone — the decision recorded 2026-11-19 14:21Z: every shipped
/// transport stamps, and refusing an absent stamp would break host test suites on a
/// patch release. The third credential-client refusal, any 3xx, is enforced outside this
/// class — AllowAutoRedirect=false on the guard's transport plus CredProxTokenClientFilter —
/// not by these terms. Two evasion shapes are documented limits, not blocked behavior: a
/// transport that stamps the ORIGINAL configured request on another host's response,
/// and a transport that clears the stamp; both are host-supplied primary-handler
/// behavior beyond this handler's view. Internal — no new public surface; the refusal
/// text stays per-copy by checker rule (no shared text pin).
/// </summary>
internal static class RedirectGuardRules
{
    /// <summary>True when the send ended at a different address than the one requested.</summary>
    internal static bool WasRedirected(HttpRequestMessage request, Uri? configured) =>
        configured is not null && request.RequestUri is { } effective && !effective.Equals(configured);

    /// <summary>True when the response stamps an effective request URI that differs
    /// from the configured address (scheme, host, port and path — a differing query
    /// is ordinary): the signal by which a transport that redirects over its own inner
    /// client admits where it ended. A transport that stamps the ORIGINAL configured
    /// request, or that clears the stamp, produces no such signal — documented limits
    /// of stamp detection (M45 security finding R-1). A response with no stamp is
    /// accepted on this term alone — the shipped transports always stamp, and absence
    /// is not worth breaking hosts on a patch; the 3xx refusal is enforced outside this
    /// class, at transport level, and applies regardless.</summary>
    internal static bool EndsElsewhere(HttpResponseMessage response, Uri? configured) =>
        configured is not null
        && response.RequestMessage?.RequestUri is { } effective
        && !SameAddress(effective, configured);

    /// <summary>The combined send-time decision a guard makes after the inner send:
    /// refuse when the request was rewritten in place or the response stamps another
    /// address; the caller disposes the response and throws its own per-copy refusal.</summary>
    internal static bool ShouldRefuse(
        HttpRequestMessage request,
        Uri? configured,
        HttpResponseMessage response) =>
        WasRedirected(request, configured) || EndsElsewhere(response, configured);

    private static bool SameAddress(Uri a, Uri b) =>
        string.Equals(a.Scheme, b.Scheme, StringComparison.OrdinalIgnoreCase)
        && string.Equals(a.Host, b.Host, StringComparison.OrdinalIgnoreCase)
        && a.Port == b.Port
        && string.Equals(a.AbsolutePath, b.AbsolutePath, StringComparison.Ordinal);
}

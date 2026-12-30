using System.Net.Http;

namespace CredProx;

/// <summary>
/// The redirect-refusal decision shared by <see cref="RedirectRefusingHandler"/> and the
/// providers' own post-send checks, which keep refusing when a host supplies a client
/// without the handler.
/// Two terms are enforced here: the in-place rewrite is refused; a response with no stamp
/// is accepted on that term alone — the decision recorded: every shipped
/// transport stamps, and refusing an absent stamp would break host test suites on a
/// patch release. The third credential-client refusal, any 3xx, is enforced outside this
/// class — AllowAutoRedirect=false on the guard's transport plus CredProxTokenClientFilter —
/// not by these terms. Two evasion shapes are documented limits, not blocked behavior: a
/// transport that stamps the ORIGINAL configured request on another host's response
/// and a transport that clears the stamp; both are host-supplied primary-handler
/// behavior beyond this handler's view.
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
    /// of stamp detection. A response with no stamp is
    /// accepted on this term alone — the shipped transports always stamp, and absence
    /// is not worth breaking hosts on a patch; the 3xx refusal is enforced outside this
    /// class, at transport level, and applies regardless.</summary>
    internal static bool EndsElsewhere(HttpResponseMessage response, Uri? configured) =>
        configured is not null
        && response.RequestMessage?.RequestUri is { } effective
        && !SameAddress(effective, configured);

    /// <summary>The combined send-time decision made after the inner send: refuse when
    /// the request was rewritten in place or the response stamps another address; the
    /// caller disposes the response and throws its own refusal.</summary>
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

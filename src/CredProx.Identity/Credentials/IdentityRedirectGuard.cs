using System.Net.Http;

namespace CredProx;

/// <summary>
/// Refuses a followed redirect on the <c>credprox-token</c> clients (M45 security finding
/// F-1): a mint must never believe the response of a host nobody configured. Registered
/// with the named-client configuration by <c>AddCredProxOAuth</c>, so it covers every
/// consumer of those clients — including OIDC discovery, which fetches through a
/// retriever this package does not own. The BCL rewrites the request's
/// <see cref="HttpRequestMessage.RequestUri"/> in place when it follows (measured on
/// net10; net10.0 is the only target everywhere — net8.0 was dropped at the M5 gate
/// 2026-10-14 and CI has no net8.0 leg), so a URI change across the send is the
/// signal. A transport that performs the redirect itself over its own inner client
/// never rewrites the caller's request, so the guard also refuses any response that
/// stamps its effective request URI as another address (M45 security finding R-1).
/// Three terms are enforced: the in-place rewrite is refused; any 3xx on a credential
/// client is refused; a response with no stamp is accepted on that term alone — the
/// decision recorded 2026-11-19 14:21Z: every shipped
/// transport stamps, and refusing an absent stamp would break host test suites on a
/// patch release. Two evasion shapes are documented limits, not blocked behavior: a
/// transport that stamps the ORIGINAL configured request on another host's response,
/// and a transport that clears the stamp; both are host-supplied primary-handler
/// behavior beyond this handler's view. Internal — no new public surface. The refusal names no
/// URL and no body.
/// </summary>
internal sealed class IdentityRedirectGuard : DelegatingHandler
{
    /// <summary>True when the send ended at a different address than the one requested
    /// — the shared decision, see <see cref="RedirectGuardRules.WasRedirected"/> (visible
    /// here through the core's InternalsVisibleTo to this package).</summary>
    internal static bool WasRedirected(HttpRequestMessage request, Uri? configured) =>
        RedirectGuardRules.WasRedirected(request, configured);

    /// <summary>The shared stamp term — see <see cref="RedirectGuardRules.EndsElsewhere"/>.</summary>
    internal static bool EndsElsewhere(HttpResponseMessage response, Uri? configured) =>
        RedirectGuardRules.EndsElsewhere(response, configured);

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var configured = request.RequestUri;
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (RedirectGuardRules.ShouldRefuse(request, configured, response))
        {
            response.Dispose();
            throw new InvalidOperationException(
                "The credential endpoint redirected to another address; CredProx never follows "
                + "redirects for credential acquisition.");
        }

        return response;
    }
}

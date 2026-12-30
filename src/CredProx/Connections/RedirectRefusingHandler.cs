using System.Net.Http;

namespace CredProx;

/// <summary>
/// Refuses a followed redirect on a credential or caller-token client: a mint or a
/// token validation must never believe the response of a host nobody configured. The
/// shipped clients set <see cref="SocketsHttpHandler.AllowAutoRedirect"/> = false, so a
/// 3xx reaches the caller as a refusal; this handler covers a host-supplied primary
/// handler that follows anyway. The BCL rewrites the request's
/// <see cref="HttpRequestMessage.RequestUri"/> in place when it follows, so a URI change
/// across the send is the signal; a transport that redirects over its own inner client
/// never rewrites the caller's request, so a response that stamps another effective
/// request URI is refused too. The terms and their documented limits live in
/// <see cref="RedirectGuardRules"/>. The refusal names no URL and no body.
/// </summary>
internal sealed class RedirectRefusingHandler(string refusalMessage) : DelegatingHandler
{
    /// <summary>The refusal on the credential-acquisition clients.</summary>
    internal const string CredentialRefusal =
        "The credential endpoint redirected to another address; CredProx never follows "
        + "redirects for credential acquisition.";

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var configured = request.RequestUri;
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (RedirectGuardRules.ShouldRefuse(request, configured, response))
        {
            response.Dispose();
            throw new InvalidOperationException(refusalMessage);
        }

        return response;
    }
}

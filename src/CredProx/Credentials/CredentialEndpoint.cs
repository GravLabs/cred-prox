using System.Net.Http;

namespace CredProx;

/// <summary>
/// Sends a credential-acquisition request and refuses any answer that did not come from
/// the configured address. The redirect-refusing handler already guards the shipped
/// clients; these checks repeat at the call site so a directly constructed provider or a
/// host-supplied client without the handler still refuses. Refusals name the status only,
/// never a target URL or a response body, which may echo request fragments.
/// </summary>
internal static class CredentialEndpoint
{
    /// <summary>
    /// Sends <paramref name="request"/>, disposes it, and returns the success response.
    /// Throws when the endpoint redirected, answered from another address or failed;
    /// <paramref name="subject"/> starts each message (for example
    /// "The login endpoint for credential 'x'").
    /// </summary>
    internal static async Task<HttpResponseMessage> SendAsync(
        HttpClient client,
        HttpRequestMessage request,
        string subject,
        CancellationToken cancellationToken)
    {
        var response = await SendToConfiguredAsync(client, request, subject, cancellationToken)
            .ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            var status = (int)response.StatusCode;
            response.Dispose();
            throw new InvalidOperationException($"{subject} failed with HTTP {status}.");
        }

        return response;
    }

    /// <summary>
    /// As <see cref="SendAsync"/>, but returns a non-success response to the caller,
    /// which applies its own status handling.
    /// </summary>
    internal static async Task<HttpResponseMessage> SendToConfiguredAsync(
        HttpClient client,
        HttpRequestMessage request,
        string subject,
        CancellationToken cancellationToken)
    {
        using (request)
        {
            var configured = request.RequestUri;
            var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
            var status = (int)response.StatusCode;

            if (status is >= 300 and < 400 || RedirectGuardRules.WasRedirected(request, configured))
            {
                response.Dispose();
                throw new InvalidOperationException(
                    $"{subject} answered with a redirect "
                    + $"(HTTP {status}); CredProx never follows redirects for credential acquisition.");
            }

            if (RedirectGuardRules.EndsElsewhere(response, configured))
            {
                response.Dispose();
                throw new InvalidOperationException(
                    $"{subject} did not end at its configured address "
                    + $"(HTTP {status}); CredProx never accepts a credential response from another address.");
            }

            return response;
        }
    }
}

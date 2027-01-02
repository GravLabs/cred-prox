using System.Diagnostics;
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
    /// The largest credential-endpoint response body CredProx reads. Token, login, exchange,
    /// discovery and key-set responses are a few kilobytes; a larger body is refused before
    /// it is buffered, so an endpoint (or a network position on a plain-http one) cannot
    /// make each acquisition allocate an arbitrary amount of memory.
    /// </summary>
    internal const int MaxResponseBytes = 64 * 1024;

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
        // The one span for a credential-endpoint round trip (login exchange, token
        // exchange, key set): a remote call, so it gets a span of its own. The token
        // cache's own span stays; this one covers the wire call beneath it.
        using var activity = CredProxDiagnostics.ActivitySource.StartActivity("credential.exchange");
        activity?.SetTag("credprox.outcome", "success");
        try
        {
            return await SendToConfiguredCoreAsync(client, request, subject, cancellationToken)
                .ConfigureAwait(false);
        }
        catch
        {
            activity?.SetTag("credprox.outcome", "failure");
            throw;
        }
    }

    private static async Task<HttpResponseMessage> SendToConfiguredCoreAsync(
        HttpClient client,
        HttpRequestMessage request,
        string subject,
        CancellationToken cancellationToken)
    {
        using (request)
        {
            var configured = request.RequestUri;
            // Headers first: the status and address checks run before any body is read, and
            // the body is then read through the size bound rather than buffered whole.
            var response = await client
                .SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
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

            try
            {
                await BufferBoundedAsync(response, subject, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                response.Dispose();
                throw;
            }

            return response;
        }
    }

    /// <summary>
    /// Replaces the response content with an in-memory copy of at most
    /// <see cref="MaxResponseBytes"/>, refusing a declared or actual length above it.
    /// </summary>
    internal static async Task BufferBoundedAsync(
        HttpResponseMessage response, string subject, CancellationToken cancellationToken)
    {
        var content = response.Content;
        if (content.Headers.ContentLength > MaxResponseBytes)
        {
            throw TooLarge(subject);
        }

        var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            var buffer = new MemoryStream();
            var chunk = new byte[8192];
            int read;
            while ((read = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false)) > 0)
            {
                if (buffer.Length + read > MaxResponseBytes)
                {
                    throw TooLarge(subject);
                }

                buffer.Write(chunk, 0, read);
            }

            var bounded = new ByteArrayContent(buffer.GetBuffer(), 0, (int)buffer.Length);
            bounded.Headers.CopyHeadersFrom(content.Headers);
            response.Content = bounded;
            content.Dispose();
        }
    }

    private static InvalidOperationException TooLarge(string subject) =>
        new($"{subject} answered with a body over {MaxResponseBytes} bytes; CredProx refuses it.");
}

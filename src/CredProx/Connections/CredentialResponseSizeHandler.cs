using System.Net.Http;

namespace CredProx;

/// <summary>
/// Bounds every response on a credential-acquisition client to
/// <see cref="CredentialEndpoint.MaxResponseBytes"/>. The call-site read in
/// <see cref="CredentialEndpoint"/> already bounds the providers' own requests; this handler
/// also covers reads CredProx does not make itself, such as the identity-model document
/// retriever that loads discovery and key-set documents through the same client.
/// </summary>
internal sealed class CredentialResponseSizeHandler : DelegatingHandler
{
    private const string Subject = "The credential endpoint";

    /// <inheritdoc />
    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        try
        {
            await CredentialEndpoint.BufferBoundedAsync(response, Subject, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            response.Dispose();
            throw;
        }

        return response;
    }
}

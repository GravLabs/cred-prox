using System.Net.Http.Headers;
using System.Text;

namespace CredProx;

/// <summary>
/// Client authentication for token and login endpoints: the HTTP Basic header and the
/// OAuth client-credential form fields, written once for every provider that sends them.
/// </summary>
internal static class ClientAuthentication
{
    /// <summary>An HTTP Basic header over <c>user:password</c> in UTF-8, as given.</summary>
    public static AuthenticationHeaderValue BasicHeader(string user, string password) =>
        new("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{password}")));

    /// <summary>
    /// Authenticates an OAuth client either with a Basic header or with the
    /// <c>client_id</c> and <c>client_secret</c> form fields; a null half is left out of
    /// the form and sent empty in the header.
    /// </summary>
    public static void Apply(
        HttpRequestMessage request,
        List<KeyValuePair<string, string>> form,
        bool useBasicHeader,
        string? clientId,
        string? clientSecret)
    {
        if (useBasicHeader)
        {
            // RFC 6749 §2.3.1: both halves are form-encoded before the colon.
            request.Headers.Authorization = BasicHeader(
                Uri.EscapeDataString(clientId ?? string.Empty),
                Uri.EscapeDataString(clientSecret ?? string.Empty));
            return;
        }

        if (clientId is not null)
        {
            form.Add(new KeyValuePair<string, string>("client_id", clientId));
        }

        if (clientSecret is not null)
        {
            form.Add(new KeyValuePair<string, string>("client_secret", clientSecret));
        }
    }
}

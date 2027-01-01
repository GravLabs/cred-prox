using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace CredProx;

/// <summary>
/// Recognises the requests that carry a connection upgrade, through the
/// framework's own signals: <see cref="IHttpUpgradeFeature.IsUpgradableRequest"/>
/// for the HTTP/1.1 shape (WebSocket and any other upgrade token, however the
/// Connection header lists it), <see cref="IHttpExtendedConnectFeature.IsExtendedConnect"/>
/// for the HTTP/2 and HTTP/3 extended CONNECT, and
/// <see cref="HttpMethods.IsConnect"/> for any CONNECT at all. The
/// <c>Sec-WebSocket-Key</c> and <c>Connection: upgrade</c> headers stay as
/// belt-and-braces for hosts whose feature surface lies. Once the 101 (or the
/// extended CONNECT's 2xx) lands the socket is a tunnel: no response feature
/// can see the frames, which is what the scrubbing refusal in the transform is
/// for.
/// </summary>
internal static class UpgradeRequests
{
    /// <summary>Whether the request asks for a connection upgrade.</summary>
    internal static bool IsUpgradeRequest(HttpContext httpContext)
    {
        ArgumentNullException.ThrowIfNull(httpContext);
        var request = httpContext.Request;
        if (HttpMethods.IsConnect(request.Method))
        {
            return true;
        }

        if (httpContext.Features.Get<IHttpExtendedConnectFeature>()?.IsExtendedConnect == true)
        {
            return true;
        }

        if (httpContext.Features.Get<IHttpUpgradeFeature>()?.IsUpgradableRequest == true)
        {
            return true;
        }

        if (request.Headers["Sec-WebSocket-Key"].Count > 0)
        {
            return true;
        }

        foreach (var value in request.Headers.Connection)
        {
            foreach (var token in (value ?? string.Empty).Split(','))
            {
                if (token.Trim().Equals("upgrade", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
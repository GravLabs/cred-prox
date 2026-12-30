using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Decides the caller-token validation backchannel once, after every options callback
/// has run. Plain assignment inside <c>Configure</c> made
/// the outcome depend on who configured last: before us, the host's handler was
/// silently dropped; after us, a redirect-following host handler reopened the door
/// Here neither happens — a host that supplied no <c>BackchannelHttpHandler</c>
/// gets CredProx's redirect-refusing default — stamped with CredProx's default
/// User-Agent, the same one the token-acquisition clients send — replacing only the
/// JwtBearer handler's own default label on that transport, never an explicit host
/// value — because an identity
/// provider's edge can refuse a User-Agent-less request before it answers (product bug
/// GitHub's edge answered the UA-less token exchange 403 while every
/// offline cell passed) — and a host that supplied one keeps it, running, wrapped in
/// the same refusal so discovery and the JWKS fetch cannot land on another host's key
/// set. A host that supplies the whole <c>Backchannel</c> client owns that transport
/// itself, User-Agent included; this covers <c>BackchannelHttpHandler</c>.
/// It must be registered before every <c>AddJwtBearer</c> call for this scheme:
/// post-configures run in registration order, and JwtBearer's own builds
/// <c>options.Backchannel</c> from the handler property when it runs — deciding the
/// property afterwards changes a transport nobody reads.
/// Internal — no new public surface.
/// </summary>
internal sealed class CallerTokenBackchannelPostConfigure : IPostConfigureOptions<JwtBearerOptions>
{
    /// <summary>The refusal on the caller-token validation backchannel: OIDC discovery and
    /// the JWKS fetch ride it, and a response from another host would hand validation that
    /// host's key set.</summary>
    internal const string RedirectRefusal =
        "The caller-token authority answered from another address; CredProx never "
        + "follows redirects for caller-token validation.";

    public void PostConfigure(string? name, JwtBearerOptions options)
    {
        if (name != CallerTokenOptions.Scheme)
        {
            return;
        }

        switch (options.BackchannelHttpHandler)
        {
            case null:
                options.BackchannelHttpHandler = new CredProxUserAgentHandler
                {
                    // The JwtBearer handler labels its own requests before the first
                    // delegating handler runs; on this CredProx-built transport the label
                    // is the framework default, so the stamp replaces exactly that label.
                    ReplaceFrameworkDefaultUserAgent = true,
                    InnerHandler = new SocketsHttpHandler
                    {
                        AllowAutoRedirect = false,
                        // Mirrors the pooled-connection lifetime of the credential clients.
                        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                    },
                };
                break;
            case RedirectRefusingHandler:
                break; // already wrapped — reloads must not stack guards
            case CredProxUserAgentHandler:
                break; // already stamped — reloads must not stack stamp layers
            case { } hostHandler:
                options.BackchannelHttpHandler = new RedirectRefusingHandler(RedirectRefusal) { InnerHandler = hostHandler };
                break;
        }
    }
}

using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using System.Text.Encodings.Web;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// The ASP.NET Core authentication handler of the caller API-key scheme:
/// reads the configured inbound header, resolves the value through
/// <see cref="ICallerStore"/>, and on success produces a principal carrying the
/// <c>credprox.caller</c> and <c>credprox.keyid</c> claims. A missing, unknown, expired or
/// revoked key fails identically — the caller learns only that authentication failed, and
/// the key value never enters a log, a claim or an exception.
/// The challenge writes the <c>401 credprox.caller_unauthenticated</c> problem
/// document, so middleware-based enforcement answers the same body as the built-in
/// pipeline enforcement. Where a caller configures <c>QueryParameterName</c> (M61), the
/// same key may be presented in that one query parameter: the configured header wins
/// whenever it is present, a duplicated parameter name is refused rather than guessed,
/// and a parameter counts only for the caller that configured exactly that name — the
/// handler never logs the value either way.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CallerKeyAuthenticationHandler : AuthenticationHandler<CallerKeyOptions>
{
    private readonly ICallerStore _store;

    /// <summary>Creates the handler.</summary>
    /// <param name="options">The scheme options (header name).</param>
    /// <param name="logger">Logs authentication outcomes; messages never carry the key.</param>
    /// <param name="encoder">The URL encoder required by the base class.</param>
    /// <param name="store">The caller store resolving key values to identities.</param>
    public CallerKeyAuthenticationHandler(
        IOptionsMonitor<CallerKeyOptions> options,
        ILoggerFactory logger,
        UrlEncoder encoder,
        ICallerStore store)
        : base(options, logger, encoder)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
    }

    /// <inheritdoc />
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        var keyValue = Request.Headers[Options.HeaderName].ToString();
        string? parameterName = null;
        if (string.IsNullOrEmpty(keyValue))
        {
            // M61: the query-parameter presentation is consulted only when the header is
            // empty — the header wins wherever both are present.
            (keyValue, parameterName) = TryReadQueryParameterKey();
            if (string.IsNullOrEmpty(keyValue))
            {
                return AuthenticateResult.Fail("No caller API key was presented.");
            }
        }

        var match = await _store.ResolveKeyAsync(keyValue, Context.RequestAborted).ConfigureAwait(false);
        if (match is null
            || (parameterName is not null
                && !CallerAcceptsQueryParameter(match.Identity.CallerId, parameterName)))
        {
            // A key read from a parameter its resolved caller never configured fails on
            // this identical path: the same problem body, the same log line, no signal
            // about which half of the presentation was wrong.
            Logger.LogWarning("A caller API key failed authentication on this request.");
            return AuthenticateResult.Fail("The presented API key is not valid.");
        }

        var identity = new ClaimsIdentity(
            [
                new Claim(CallerIdentity.CallerClaimType, match.Identity.CallerId),
                new Claim(CallerIdentity.KeyIdClaimType, match.Identity.KeyId),
            ],
            authenticationType: Scheme.Name,
            nameType: CallerIdentity.CallerClaimType,
            roleType: null);

        // The presented key is a secret that rode this request: register it so a vendor
        // echo of it (in a body or an error page) is scrubbed like every other secret.
        CredProxInjectedSecrets.GetOrCreate(Context).Register(keyValue);

        Logger.LogDebug("Caller '{Caller}' authenticated with key '{KeyId}'.", match.Identity.CallerId, match.Identity.KeyId);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }

    // The query-parameter candidate (M61): every enabled name comes from the live
    // registry, ordinal-sorted so config order cannot pick a different candidate on a
    // rebind; the first present name with exactly one non-empty value is it. A duplicate
    // presentation is ambiguous and skipped — never guessed — and an empty value presents
    // no key. The registry is registered only by caller-auth hosts, so it is taken from
    // RequestServices rather than the constructor: the public constructor shape is
    // unchanged and a host without caller auth simply has no candidate.
    private (string Value, string? ParameterName) TryReadQueryParameterKey()
    {
        if (Context.RequestServices.GetService<CallerRegistryProvider>() is not { } registry)
        {
            return (string.Empty, null);
        }

        var names = new List<string>();
        foreach (var callerId in registry.Current.CallerIds)
        {
            if (registry.Current.TryGet(callerId, out var definition)
                && definition.QueryParameterName is { } configured)
            {
                names.Add(configured);
            }
        }

        names.Sort(StringComparer.Ordinal);
        foreach (var name in names)
        {
            var values = Request.Query[name];
            if (values.Count == 1 && !string.IsNullOrEmpty(values[0]))
            {
                return (values[0]!, name);
            }
        }

        return (string.Empty, null);
    }

    // The candidate counts only for the caller that configured exactly this name
    // (ordinal) — a key that belongs to a caller without the option, or to the same
    // option under a different name, fails as an unknown key.
    private bool CallerAcceptsQueryParameter(string callerId, string parameterName)
    {
        var registry = Context.RequestServices.GetService<CallerRegistryProvider>();
        return registry is not null
            && registry.Current.TryGet(callerId, out var definition)
            && QueryParameterKeyStripFeature.IsConfiguredQueryName(parameterName, definition.QueryParameterName);
    }

    /// <inheritdoc />
    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        await CredProxProblemResponses
            .WriteAsync(Response, StatusCodes.Status401Unauthorized, "credprox.caller_unauthenticated",
                "A valid caller API key is required.")
            .ConfigureAwait(false);
    }
}

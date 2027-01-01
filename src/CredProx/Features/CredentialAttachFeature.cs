using System.Diagnostics.CodeAnalysis;
using System.Net.Http;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// The built-in <see cref="Stage.AttachCredential"/> feature
/// resolves the route's
/// <c>CredProx.Credential</c> binding, admits the partition (the credential's own
/// allow-list gates its endpoint, secrets and cache key; otherwise the destination's
/// admitted value is reused), obtains the value through the token cache, and attaches it
/// to the outbound request — replacing, never merging, a caller-supplied
/// <c>Authorization</c>. A credential that cannot be obtained answers
/// <c>502 credprox.credential_unavailable</c> and the request is not forwarded.
/// </summary>
/// <remarks>
/// On success the acquire/invalidate/attach triple is stashed on the outbound message so
/// the cluster-level refresh-on-401 handler can act on a 401 without knowing credentials.
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class CredentialAttachFeature : IRequestFeature
{
    /// <summary>
    /// The shortest time between two refresh-on-401 refetches of one cached credential and
    /// partition. Long enough to bound a caller-provoked 401 to a trickle of token requests,
    /// short enough that a token the vendor revoked twice in a row recovers quickly.
    /// </summary>
    internal static readonly TimeSpan ForcedRefreshInterval = TimeSpan.FromSeconds(30);

    private readonly CredentialRegistryProvider _registryProvider;
    private readonly ITokenCache _cache;
    private readonly ILogger<CredentialAttachFeature> _logger;

    /// <summary>Creates the feature.</summary>
    /// <param name="registryProvider">The reload-aware credential registry.</param>
    /// <param name="cache">The token cache the invalidate step drops keys from.</param>
    /// <param name="logger">Logs acquisition failures (messages never contain values).</param>
    public CredentialAttachFeature(
        CredentialRegistryProvider registryProvider,
        ITokenCache cache,
        ILogger<CredentialAttachFeature> logger)
    {
        _registryProvider = registryProvider ?? throw new ArgumentNullException(nameof(registryProvider));
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public Stage Stage => Stage.AttachCredential;

    /// <inheritdoc />
    public async ValueTask ApplyAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (context.Features.Get<CredProxRequestState>() is not { } state)
        {
            return;
        }

        if (CredProxMetadata.GetRouteMetadata(context) is not { } metadata
            || !metadata.TryGetValue(CredProxMetadata.Credential, out var name)
            || string.IsNullOrEmpty(name))
        {
            return; // route attaches no credential
        }

        var binding = (state.CredentialSnapshot ??= _registryProvider.Current).Get(name);

        if (!await TryAdmitPartitionAsync(context, state, binding, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        var partition = state.Partition;

        var (hasInboundToken, inboundToken) = await TryReadRequiredInboundTokenAsync(context, state, binding).ConfigureAwait(false);
        if (!hasInboundToken)
        {
            return;
        }

        var credentialContext = new CredentialRequestContext
        {
            CredentialName = name,
            Partition = partition,
            InboundToken = inboundToken,
        };

        var (obtained, value) = await TryObtainCredentialAsync(
            context, state, binding, credentialContext, cancellationToken).ConfigureAwait(false);
        if (!obtained)
        {
            return;
        }

        if (binding.Attach is not { } attach)
        {
            return; // signature-style credential: nothing to place on the request
        }

        if (!await TryPlaceCredentialAsync(state, binding, name, attach, value).ConfigureAwait(false))
        {
            return;
        }

        StashRefreshTargets(context, state, binding, credentialContext, partition, attach, value);
    }

    /// <summary>
    /// Resolves the credential's own partition source, when it has one, and records the
    /// admitted value on the state. A refused partition answers its problem and returns
    /// <see langword="false"/>.
    /// </summary>
    private static async ValueTask<bool> TryAdmitPartitionAsync(
        HttpContext context, CredProxRequestState state, CredentialBinding binding, CancellationToken cancellationToken)
    {
        if (binding.PartitionSource is not { } partitionSource)
        {
            return true;
        }

        try
        {
            state.Partition = await partitionSource.ResolveAsync(context, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (PartitionNotAllowedException ex)
        {
            await state
                .AbortAsync(ex.StatusCode, ex.Code, ex.Title)
                .ConfigureAwait(false);
            return false;
        }
    }

    /// <summary>
    /// Delegated credentials: the inbound bearer token rides the context, but only to
    /// options that declare the need (secret scoping, rule 4). No token on the request is
    /// the caller's problem — 401 before the provider or the IdP runs.
    /// </summary>
    private static async ValueTask<(bool Admitted, string? Token)> TryReadRequiredInboundTokenAsync(
        HttpContext context, CredProxRequestState state, CredentialBinding binding)
    {
        if (binding.Options is not IRequiresInboundToken)
        {
            return (true, null);
        }

        if (TryReadBearerToken(context) is { } inboundToken)
        {
            return (true, inboundToken);
        }

        await state
            .AbortAsync(StatusCodes.Status401Unauthorized, ProblemCodes.InboundTokenMissing,
                "This route requires an inbound bearer token.")
            .ConfigureAwait(false);
        return (false, null);
    }

    /// <summary>
    /// Obtains the credential value. Each failure answers its own problem — consent 401,
    /// rejected inbound token 401, anything else 502 — and returns <see langword="false"/>.
    /// </summary>
    private async ValueTask<(bool Obtained, string Value)> TryObtainCredentialAsync(
        HttpContext context,
        CredProxRequestState state,
        CredentialBinding binding,
        CredentialRequestContext credentialContext,
        CancellationToken cancellationToken)
    {
        var name = credentialContext.CredentialName;
        try
        {
            return (true, await binding.GetCredential(credentialContext, cancellationToken).ConfigureAwait(false));
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (ConsentRequiredException ex)
        {
            await AbortConsentRequiredAsync(context, state, binding, name, ex).ConfigureAwait(false);
            return (false, string.Empty);
        }
        catch (InboundTokenRejectedException ex)
        {
            // The caller's token failed validation — 401, not the generic 502.
            // The message names the credential and the failure kind, never the token.
            _logger.LogWarning(
                "The inbound token for credential '{Credential}' was rejected: {Reason}",
                name, ex.Reason);

            await state
                .AbortAsync(StatusCodes.Status401Unauthorized, ProblemCodes.InboundTokenInvalid,
                    $"The inbound token was rejected ({ex.Reason}).")
                .ConfigureAwait(false);
            return (false, string.Empty);
        }
        catch (Exception ex)
        {
            // A provider here may be a third party, and its message is its own — the log
            // names the exception type, not the text; the caller sees only the static
            // problem response.
            _logger.LogWarning(
                "The credential '{Credential}' could not be obtained for this request ({ErrorType}).",
                name, ex.GetType().Name);

            await state
                .AbortAsync(StatusCodes.Status502BadGateway, ProblemCodes.CredentialUnavailable,
                    "The outbound credential could not be obtained.")
                .ConfigureAwait(false);
            return (false, string.Empty);
        }
    }

    /// <summary>
    /// The user has not authorized this application yet — a precise 401 with the consent
    /// entry point, not the generic 502. The URL reaches the body only when it is safe to
    /// hand to a browser; the problem lands either way and the exception message never does.
    /// </summary>
    private async ValueTask AbortConsentRequiredAsync(
        HttpContext context, CredProxRequestState state, CredentialBinding binding, string name, ConsentRequiredException ex)
    {
        var authorizeUrl = ConsentUrlSanitizer.Sanitize(context, binding.Options, ex.AuthorizeUrl, out var secretParams);
        if (authorizeUrl is null)
        {
            if (secretParams is { Length: > 0 })
            {
                // the operator hears what carried a secret — escaped
                // parameter names (or the path/fragment marker), never values.
                _logger.LogWarning(
                    "The credential '{Credential}' requires user consent, but the provider's authorize URL carries secret-bearing content ('{SecretBearing}'); the response omits the URL.",
                    name, secretParams);
            }
            else
            {
                _logger.LogWarning(
                    "The credential '{Credential}' requires user consent, but the provider's authorize URL is not an absolute http(s) URL without credentials; the response omits it.",
                    name);
            }

            await state
                .AbortAsync(StatusCodes.Status401Unauthorized, ProblemCodes.ConsentRequired,
                    "The user has not yet authorized this application.")
                .ConfigureAwait(false);
            return;
        }

        _logger.LogWarning(
            "The credential '{Credential}' requires user consent.", name);

        await state
            .AbortAsync(StatusCodes.Status401Unauthorized, ProblemCodes.ConsentRequired,
                "The user has not yet authorized this application.",
                new Dictionary<string, object?> { ["authorize_url"] = authorizeUrl })
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Places the value on the outbound request. A placement failure answers the static
    /// credential problem, not the catch-all 500, and returns <see langword="false"/>.
    /// </summary>
    private async ValueTask<bool> TryPlaceCredentialAsync(
        CredProxRequestState state,
        CredentialBinding binding,
        string name,
        Action<HttpRequestMessage, string> attach,
        string value)
    {
        try
        {
            // On the live pipeline YARP assembles RequestUri only after every transform
            // completes, so it is null while features run. A query placement needs the
            // final URI now; a RequestUri assigned during transforms survives YARP's
            // final assembly unchanged, so building it from the state's final parts is
            // exact, not a guess. Inside the try: a malformed prefix that survives startup
            // validation must answer the credential problem, not the catch-all 500.
            if (state.ProxyRequest.RequestUri is null
                && binding.Options is IHasAttachment { Location: CredentialLocation.Query })
            {
                state.ProxyRequest.RequestUri = state.BuildOutboundUri();
            }

            attach(state.ProxyRequest, value);
            return true;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Placement failed (e.g. no URI could be built for a query credential); the
            // log names the exception type, not its text.
            _logger.LogWarning(
                "The credential '{Credential}' could not be placed on the outbound request ({ErrorType}).",
                name, ex.GetType().Name);

            await state
                .AbortAsync(StatusCodes.Status502BadGateway, ProblemCodes.CredentialUnavailable,
                    "The outbound credential could not be obtained.")
                .ConfigureAwait(false);
            return false;
        }
    }

    /// <summary>
    /// Records the placed value for the response scrubber and stashes the
    /// acquire/invalidate/attach triple for the refresh-on-401 handler.
    /// </summary>
    private void StashRefreshTargets(
        HttpContext context,
        CredProxRequestState state,
        CredentialBinding binding,
        CredentialRequestContext credentialContext,
        string? partition,
        Action<HttpRequestMessage, string> attach,
        string value)
    {
        // Whatever just went on the wire is recorded for the response scrubber — if the
        // upstream reflects it back, the caller must not see it.
        var injected = CredProxInjectedSecrets.GetOrCreate(context);
        injected.Register(value);

        // A delegated provider records its effective cache partition (per-user) on
        // the context; the 401 invalidation must drop that entry, not the plain one.
        var name = credentialContext.CredentialName;
        var cachePartition = credentialContext.CachePartition ?? partition;
        state.ProxyRequest.Options.Set(
            CredProxRequestOptions.TokenRefresh,
            new TokenRefreshTargets(
                acquireToken => binding.GetCredential(credentialContext, acquireToken),
                // Only the value this request carried is dropped, and at most once per
                // cool-down: a caller that can provoke 401s cannot turn each one into a
                // token-endpoint round trip that also discards everyone's token.
                invalidate: () => _cache.TryInvalidate(name, cachePartition, value, ForcedRefreshInterval),
                // The refresh-on-401 replacement goes on the wire too; a reflecting
                // response must not carry it either.
                attach: (request, replacement) =>
                {
                    injected.Register(replacement);
                    attach(request, replacement);
                }));
    }

    /// <summary>
    /// Reads the inbound bearer token (scheme stripped). A present-but-non-Bearer
    /// <c>Authorization</c> header counts as no token: delegated routes take bearer
    /// credentials and nothing else.
    /// </summary>
    private static string? TryReadBearerToken(HttpContext context)
    {
        var header = context.Request.Headers.Authorization.ToString();
        const string bearerPrefix = "Bearer ";
        return header.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase)
            && header[bearerPrefix.Length..].Trim() is { Length: > 0 } token
                ? token
                : null;
    }
}

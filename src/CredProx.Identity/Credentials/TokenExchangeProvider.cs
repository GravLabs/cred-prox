using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;
using System.Text.Json;
using CredProx.Abstractions;
using Microsoft.Extensions.Logging;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace CredProx;

/// <summary>
/// The built-in <c>TokenExchange</c> provider:
/// validates the caller's inbound user token (signature, issuer, audience, lifetime) through
/// OIDC discovery or an explicit JWKS, derives the user subject from the <em>validated</em>
/// claims, and exchanges the token at the configured endpoint — RFC 8693 shape.
/// The exchanged token is cached per <c>(credential, partition +
/// subject)</c> (the combined value is recorded on the context so refresh-on-401 drops the
/// right per-user entry) and attached to the request; the inbound token is never cached
/// logged, or forwarded.
/// </summary>
/// <remarks>
/// Validation runs on every request (the subject must be non-forgeable before it keys the
/// cache); the discovery/JWKS documents are fetched lazily and cached with key rotation
/// the JwtBearer way. A rejected inbound token fails as
/// <see cref="InboundTokenRejectedException"/> (401); an exchange-endpoint failure fails as
/// <see cref="InvalidOperationException"/> (502, negative-cached). The exchanged token's
/// lifetime follows the rule every token provider shares (see
/// <see cref="TokenExchangeOptions.ExpiresInField"/>). Messages never contain token values
/// or response bodies.
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class TokenExchangeProvider : ICredentialProvider<TokenExchangeOptions>
{
    private const string Rfc8693Grant = "urn:ietf:params:oauth:grant-type:token-exchange";
    private const string AccessTokenTokenType = "urn:ietf:params:oauth:token-type:access_token";

    private readonly ITokenCache _cache;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TimeProvider _time;
    private readonly ILogger<TokenExchangeProvider>? _logger;
    private readonly JsonWebTokenHandler _handler = new();

    // Zero and the empty string mean "no stated expiry" (DefaultLifetime), and a lifetime
    // over 24 h is capped; each deserves one loud notice per credential.
    private readonly OnceGate _zeroLifetimeLogged = new();
    private readonly OnceGate _emptyLifetimeLogged = new();
    private readonly OnceGate _cappedLifetimeLogged = new();

    // One configuration manager per Authority; each caches its discovery document and
    // refreshes on key rotation. Explicit-JwksUri mode fetches the set directly (the
    // IdentityModel library ships no JWKS ConfigurationManager retriever in 8.x).
    // Keyed by (authority, connection): the metadata fetch runs on the same per-connection
    // egress client as the JWKS and token calls, so two credentials sharing an authority
    // over different connections get clients with the right proxy settings.
    // RequireHttps is part of the cache key: a credential that opted out of https
    // metadata must not hand its http-tolerant manager to one that did not.
    private readonly ConcurrentDictionary<(string Authority, string? Connection, bool RequireHttps), IConfigurationManager<OpenIdConnectConfiguration>> _oidcConfigs = new();
    // Keyed by (url, posture) for the same reason as _oidcConfigs: keys fetched under an
    // explicit http opt-out must never satisfy a credential that still requires https on
    // the same URI.
    private readonly ConcurrentDictionary<(string Url, bool RequireHttps), CachedKeys> _directJwks = new();

    // Direct-JWKS refresh window; a key-not-found rejection also evicts the entry so the
    // next request refetches (rotation self-heals within one request).
    private static readonly TimeSpan JwksRefreshInterval = TimeSpan.FromMinutes(15);

    // The shortest time between two key-not-found evictions of one key set. Anyone can send
    // a token with a made-up kid, so without it every such token would cost a JWKS fetch;
    // the first one after a quiet spell still evicts, so a real rotation heals at once.
    // Five minutes matches the identity-model refresh interval that throttles Authority mode.
    internal static readonly TimeSpan JwksForcedRefreshInterval = TimeSpan.FromMinutes(5);

    private readonly ConcurrentDictionary<(string Url, bool RequireHttps), DateTimeOffset> _jwksEvictedAt = new();

    private sealed record CachedKeys(IList<SecurityKey> Keys, DateTimeOffset FetchedAt);

    /// <summary>Creates the provider.</summary>
    /// <param name="cache">The token cache; the delegated key is <c>(credential, partition + subject)</c>.</param>
    /// <param name="httpClientFactory">The factory for token-endpoint clients.</param>
    /// <param name="time">The time source for expiry and token-clock decisions.</param>
    public TokenExchangeProvider(
        ITokenCache cache,
        IHttpClientFactory httpClientFactory,
        TimeProvider time)
        : this(cache, httpClientFactory, time, logger: null)
    {
    }

    /// <summary>Creates the provider with an operator log for lifetime notices.</summary>
    /// <param name="cache">The token cache; the delegated key is <c>(credential, partition + subject)</c>.</param>
    /// <param name="httpClientFactory">The factory for token-endpoint clients.</param>
    /// <param name="time">The time source for expiry and token-clock decisions.</param>
    /// <param name="logger">
    /// Optional log for per-credential lifetime notices (zero or empty lifetime and the 24-hour cap);
    /// <c>null</c> stays silent, as the three-parameter overload does.
    /// </param>
    public TokenExchangeProvider(
        ITokenCache cache,
        IHttpClientFactory httpClientFactory,
        TimeProvider time,
        ILogger<TokenExchangeProvider>? logger)
    {
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _logger = logger;
    }

    /// <inheritdoc />
    public string Type => "TokenExchange";

    /// <inheritdoc />
    public async ValueTask<string> GetCredentialAsync(
        TokenExchangeOptions options,
        ISecretAccessor secrets,
        CredentialRequestContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(context);

        // The core refuses the request before the provider when the options declare
        // IRequiresInboundToken and no token arrived; a null here is a wiring bug.
        var inbound = context.InboundToken
            ?? throw new InvalidOperationException(
                $"Credential '{context.CredentialName}' requires an inbound token the core did not deliver.");

        var inboundIdentity = await ValidateAndGetSubjectAsync(
            options, secrets, context, inbound, cancellationToken).ConfigureAwait(false);
        var subject = inboundIdentity.Subject;

        // Per-user cache key: the subject, the inbound client and the scopes are
        // identifiers, not secrets; the raw inbound token never enters the key. Record
        // it so refresh-on-401 invalidates this exact entry.
        var cachePartition = BuildCachePartition(
            context.Partition, subject, inboundIdentity.Client, inboundIdentity.Scopes);
        context.CachePartition = cachePartition;

        return await _cache
            .GetTokenAsync(
                context.CredentialName,
                cachePartition,
                ct => ExchangeAsync(context.CredentialName, context.Partition, options, secrets, inbound, ct),
                cancellationToken,
                OptionsFingerprint.ForBound(options, static o => Fingerprint(o)))
            .ConfigureAwait(false);
    }

    private async ValueTask<(string Subject, string Client, string Scopes)> ValidateAndGetSubjectAsync(
        TokenExchangeOptions options,
        ISecretAccessor secrets,
        CredentialRequestContext context,
        string inbound,
        CancellationToken cancellationToken)
    {
        var audience = await TemplateExpander.ExpandAsync(options.InboundAudience!, context.Partition, secrets, cancellationToken)
            .ConfigureAwait(false);

        IEnumerable<SecurityKey>? signingKeys;
        string? issuer = options.Issuer;
        string? directJwksUri = null;
        ConfigurationManager<OpenIdConnectConfiguration>? oidcManager = null;
        if (!string.IsNullOrEmpty(options.Authority))
        {
            var authority = await TemplateExpander.ExpandAsync(options.Authority!, context.Partition, secrets, cancellationToken)
                .ConfigureAwait(false);
            var manager = CreateOidcManager(authority, options.Connection, options.RequireHttpsMetadata);
            oidcManager = (ConfigurationManager<OpenIdConnectConfiguration>)manager;
            var oidc = await GetConfigurationAsync(manager, "authority", cancellationToken).ConfigureAwait(false);
            signingKeys = oidc.SigningKeys;
            issuer ??= oidc.Issuer;
        }
        else
        {
            directJwksUri = await TemplateExpander.ExpandAsync(options.JwksUri!, context.Partition, secrets, cancellationToken)
                .ConfigureAwait(false);
            signingKeys = await GetDirectKeysAsync(directJwksUri, options, forceRefresh: false, cancellationToken)
                .ConfigureAwait(false);
        }

        var parameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,
            ClockSkew = options.ClockSkew,
            IssuerSigningKeys = signingKeys,
        };

        var result = await _handler.ValidateTokenAsync(inbound, parameters).ConfigureAwait(false);
        if (!result.IsValid && directJwksUri is not null && result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            // A key-not-found in direct-JWKS mode is usually rotation: evict so the next
            // request refetches, at most once per cool-down. The reported kind is still
            // "signature" for this request.
            var cacheKey = (directJwksUri, options.RequireHttpsMetadata);
            var now = _time.GetUtcNow();
            if (now - _jwksEvictedAt.GetValueOrDefault(cacheKey, DateTimeOffset.MinValue) >= JwksForcedRefreshInterval)
            {
                _jwksEvictedAt[cacheKey] = now;
                _directJwks.TryRemove(cacheKey, out _);
            }
        }

        if (!result.IsValid && oidcManager is not null && result.Exception is SecurityTokenSignatureKeyNotFoundException)
        {
            // Authority mode: the IdP rotated to a new kid. Refresh the discovery
            // document and re-validate once before reporting the signature failure.
            oidcManager.RequestRefresh();
            var refreshed = await GetConfigurationAsync(oidcManager, "authority", cancellationToken).ConfigureAwait(false);
            parameters.IssuerSigningKeys = refreshed.SigningKeys;
            result = await _handler.ValidateTokenAsync(inbound, parameters).ConfigureAwait(false);
        }

        if (!result.IsValid)
        {
            // The kind only — never the token, its header, or its claims.
            var reason = MapReason(result.Exception);
            throw new InboundTokenRejectedException(
                reason,
                $"The inbound token for credential '{context.CredentialName}' failed validation ({reason}).");
        }

        var subject = result.ClaimsIdentity?.FindFirst(options.SubjectClaim)?.Value;
        if (string.IsNullOrEmpty(subject))
        {
            throw new InboundTokenRejectedException(
                "missing-subject",
                $"The inbound token for credential '{context.CredentialName}' carries no '{options.SubjectClaim}' claim.");
        }

        // The client and the scopes ride the cache key: two inbound tokens for the
        // same subject but different clients or scopes must not share one exchanged
        // token, or the first exchange answers the second caller's request.
        var client = result.ClaimsIdentity is null
            ? ""
            : result.ClaimsIdentity.FindFirst("azp")?.Value
                ?? result.ClaimsIdentity.FindFirst("appid")?.Value
                ?? "";
        var scopes = result.ClaimsIdentity is null
            ? ""
            : string.Join(
                ' ',
                result.ClaimsIdentity.FindAll("scp").Select(c => c.Value)
                    .Concat(result.ClaimsIdentity.FindAll("scope").Select(c => c.Value))
                    .Concat(result.ClaimsIdentity.FindAll("roles").Select(c => c.Value)));
        return (subject, client, scopes);
    }

    // Length-prefixed throughout so a stored composite cannot be re-split into a
    // (partition, subject, client, scopes) tuple belonging to somebody else.
    private static string BuildCachePartition(
        string? partition, string subject, string client, string scopes)
    {
        var key = $"u:{subject.Length}:{subject}|c:{client.Length}:{client}|s:{scopes.Length}:{scopes}";
        return partition is null
            ? key
            : $"p:{partition.Length}:{partition}|{key}";
    }

    private static string MapReason(Exception? exception) => exception switch
    {
        SecurityTokenExpiredException => "expired",
        SecurityTokenNotYetValidException => "not-yet-valid",
        // JsonWebTokenHandler reports lifetime failures as the base lifetime exception.
        SecurityTokenInvalidLifetimeException => "expired",
        SecurityTokenInvalidIssuerException => "issuer",
        SecurityTokenInvalidAudienceException => "audience",
        SecurityTokenSignatureKeyNotFoundException => "signature",
        SecurityTokenInvalidSignatureException => "signature",
        _ => "malformed",
    };

    private async ValueTask<IList<SecurityKey>> GetDirectKeysAsync(
        string jwksUri,
        TokenExchangeOptions options,
        bool forceRefresh,
        CancellationToken cancellationToken)
    {
        // Fail closed on the same rule as discovery (docs/adr/0003), and FIRST: the check
        // sits above the cache read so the cache can never become a side channel that
        // serves http-fetched keys to an https-posture credential (the cache is also
        // keyed by posture). The startup validator sees the configured literal; this
        // guard also covers a template-expanded http URL. Discovery is covered by
        // Wilson's own RequireHttps; direct JWKS has no retriever to carry the rule, so
        // it lives here.
        var cacheKey = (jwksUri, options.RequireHttpsMetadata);
        if (options.RequireHttpsMetadata && TokenExchangeOptions.IsPlainHttp(jwksUri))
        {
            throw new InvalidOperationException(
                $"The token-exchange JWKS '{jwksUri}' uses plain http; key material for inbound validation must " +
                $"come over https unless {nameof(TokenExchangeOptions.RequireHttpsMetadata)} is false.");
        }

        if (!forceRefresh
            && _directJwks.TryGetValue(cacheKey, out var cached)
            && _time.GetUtcNow() - cached.FetchedAt < JwksRefreshInterval)
        {
            return cached.Keys;
        }

        string json;
        try
        {
            var client = _httpClientFactory.CreateClient(CredProxHttpClientNames.ForConnection(options.Connection));
            // Explicit request (not GetStringAsync) so a redirect is a refusal this provider
            // sees and names; a failure status keeps EnsureSuccessStatusCode's wording.
            using var response = await CredentialEndpoint.SendToConfiguredAsync(
                    client,
                    new HttpRequestMessage(HttpMethod.Get, jwksUri),
                    $"The token-exchange JWKS '{jwksUri}'",
                    cancellationToken)
                .ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new InvalidOperationException(
                $"The token-exchange JWKS '{jwksUri}' could not be retrieved: {ex.Message}", ex);
        }

        IList<SecurityKey> keys;
        try
        {
            keys = JsonWebKeySet.Create(json).Keys.Select(static key => (SecurityKey)key).ToList();
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new InvalidOperationException(
                $"The token-exchange JWKS '{jwksUri}' is malformed.", ex);
        }

        _directJwks[cacheKey] = new CachedKeys(keys, _time.GetUtcNow());
        return keys;
    }

    private async ValueTask<(string Value, DateTimeOffset ExpiresAt)> ExchangeAsync(
        string credentialName,
        string? partition,
        TokenExchangeOptions options,
        ISecretAccessor secrets,
        string inbound,
        CancellationToken cancellationToken)
    {
        var tokenEndpoint = await ResolveTokenEndpointAsync(options, partition, secrets, cancellationToken)
            .ConfigureAwait(false);

        var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint);
        var form = new List<KeyValuePair<string, string>>();

        form.Add(new KeyValuePair<string, string>("grant_type", Rfc8693Grant));
        form.Add(new KeyValuePair<string, string>("subject_token", inbound));
        form.Add(new KeyValuePair<string, string>(
            "subject_token_type", options.SubjectTokenType ?? AccessTokenTokenType));

        if (!string.IsNullOrEmpty(options.RequestedTokenType))
        {
            form.Add(new KeyValuePair<string, string>("requested_token_type", options.RequestedTokenType));
        }

        if (!string.IsNullOrEmpty(options.IssuedTokenType))
        {
            form.Add(new KeyValuePair<string, string>("issued_token_type", options.IssuedTokenType));
        }

        if (options.RequestedAudience is { Length: > 0 })
        {
            var requestedAudience = await TemplateExpander.ExpandAsync(options.RequestedAudience, partition, secrets, cancellationToken)
                .ConfigureAwait(false);
            // RFC 8693 names this parameter `audience` (Keycloak rejects `aud`).
            form.Add(new KeyValuePair<string, string>("audience", requestedAudience));
        }

        if (!string.IsNullOrEmpty(options.Act))
        {
            form.Add(new KeyValuePair<string, string>("act", options.Act));
        }

        if (options.Scope is { Length: > 0 })
        {
            var scope = await TemplateExpander.ExpandAsync(options.Scope, partition, secrets, cancellationToken).ConfigureAwait(false);
            form.Add(new KeyValuePair<string, string>("scope", scope));
        }

        var clientId = await TemplateExpander.ExpandAsync(options.ClientId!, partition, secrets, cancellationToken).ConfigureAwait(false);
        var clientSecret = await TemplateExpander.ExpandOptionalAsync(options.ClientSecret, partition, secrets, cancellationToken)
            .ConfigureAwait(false);

        ClientAuthentication.Apply(
            request,
            form,
            options.ClientAuthentication == OAuthClientAuthentication.BasicHeader,
            clientId,
            clientSecret);

        request.Content = new FormUrlEncodedContent(form);

        var client = _httpClientFactory.CreateClient(CredProxHttpClientNames.ForConnection(options.Connection));
        // The IdP error body may echo request fragments (including the assertion), so a
        // failure names the status code alone.
        using var response = await CredentialEndpoint.SendAsync(
                client, request, $"The token-exchange endpoint for credential '{credentialName}'", cancellationToken)
            .ConfigureAwait(false);

        var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        string accessToken;
        TimeSpan lifetime;
        try
        {
            using var document = JsonDocument.Parse(json);
            accessToken = ReadRequiredString(document.RootElement, options.TokenField);

            lifetime = options.DefaultLifetime;
            if (options.ExpiresInField is not null &&
                document.RootElement.TryGetProperty(options.ExpiresInField, out var expiresIn))
            {
                lifetime = ReadLifetime(expiresIn, options.ExpiresInField, options.DefaultLifetime, credentialName);
            }
        }
        catch (Exception ex) when (ex is (JsonException or InvalidOperationException or FormatException or OverflowException)
            and not NegativeExpiresInRejectedException
            and not InvalidExpiresInRejectedException
            and not TokenValidationException)
        {
            throw new TokenValidationException(
                $"The token-exchange endpoint for credential '{credentialName}' returned a malformed token response.", ex);
        }

        return (accessToken, _time.GetUtcNow() + lifetime);
    }

    private async ValueTask<string> ResolveTokenEndpointAsync(
        TokenExchangeOptions options,
        string? partition,
        ISecretAccessor secrets,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrEmpty(options.TokenEndpoint))
        {
            return await TemplateExpander.ExpandAsync(options.TokenEndpoint, partition, secrets, cancellationToken).ConfigureAwait(false);
        }

        // Authority mode: the discovered token_endpoint.
        var authority = await TemplateExpander.ExpandAsync(options.Authority!, partition, secrets, cancellationToken)
            .ConfigureAwait(false);
        var manager = CreateOidcManager(authority, options.Connection, options.RequireHttpsMetadata);
        var oidc = await GetConfigurationAsync(manager, "authority", cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrEmpty(oidc.TokenEndpoint))
        {
            throw new InvalidOperationException(
                "The authority's discovery document carries no token_endpoint; set TokenEndpoint explicitly.");
        }

        return oidc.TokenEndpoint;
    }

    // Key material that validates INBOUND user tokens is a different risk class from
    // outbound token endpoints: over plain http anyone on the network path can swap the
    // keys and forge a token CredProx will exchange. RequireHttpsMetadata (default true
    // the JwtBearer contract, docs/adr/0003) governs the flag; the startup validator
    // refuses http metadata unless it is opted out, and this retriever fails closed the
    // same way at runtime (including for a template-expanded http authority). With the
    // opt-out, plain http is a supported private-IdP configuration; the fetch rides the
    // credential's per-connection egress client like JWKS and token do (egress doctrine).
    private IConfigurationManager<OpenIdConnectConfiguration> CreateOidcManager(string authority, string? connection, bool requireHttps) =>
        _oidcConfigs.GetOrAdd(
            (authority, connection, requireHttps),
            key => new ConfigurationManager<OpenIdConnectConfiguration>(
                key.Authority.TrimEnd('/') + "/.well-known/openid-configuration",
                new OpenIdConnectConfigurationRetriever(),
                new HttpDocumentRetriever(
                    _httpClientFactory.CreateClient(CredProxHttpClientNames.ForConnection(key.Connection)))
                {
                    RequireHttps = key.RequireHttps,
                }));

    private static async ValueTask<T> GetConfigurationAsync<T>(
        IConfigurationManager<T> manager, string what, CancellationToken cancellationToken)
        where T : class
    {
        try
        {
            return await manager.GetConfigurationAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Unreachable/malformed IdP metadata is a credential failure (502), not a
            // caller rejection; the message names the source, never a token.
            throw new InvalidOperationException($"The token-exchange {what} could not be retrieved: {ex.Message}", ex);
        }
    }

    // Every option that decides which token the vendor issues, or whose subject it
    // belongs to: the inbound validation settings decide whose "sub" a cached entry is
    // keyed under, so a move to a new Authority or SubjectClaim must not reuse entries
    // keyed under the old one. The client secret enters only through SecretField: a
    // reference by name, a literal as a marker, since the fingerprint is stored and a
    // literal could be recovered from it. Left out:
    // RequireHttpsMetadata and ClockSkew (validation transport and tolerance, not
    // identity), ExpiresInField and DefaultLifetime (cache lifetime), Partition (the
    // partition value is already part of the cache key) and TokenTypeName (attachment only).
    internal static string Fingerprint(TokenExchangeOptions options) =>
        OptionsFingerprint.Compute(
            options.Mode.ToString(),
            options.Authority,
            options.Issuer,
            options.JwksUri,
            options.InboundAudience,
            options.SubjectClaim,
            options.TokenEndpoint,
            options.ClientId,
            OptionsFingerprint.SecretField(options.ClientSecret),
            options.ClientAuthentication.ToString(),
            options.Scope,
            options.SubjectTokenType,
            options.RequestedTokenType,
            options.IssuedTokenType,
            options.RequestedAudience,
            options.Act,
            options.TokenField,
            options.Connection);

    private static string ReadRequiredString(JsonElement root, string property)
    {
        if (!root.TryGetProperty(property, out var element) ||
            element.ValueKind != JsonValueKind.String ||
            element.GetString() is not { Length: > 0 } value)
        {
            throw new InvalidOperationException($"The token response is missing the '{property}' value.");
        }
        if (value.Any(c => c < 0x21 || c == 0x7f))
        {
            throw new TokenValidationException(
                $"The token response's '{property}' value carries a control character; it is rejected as malformed.");
        }

        return value;
    }

    private TimeSpan ReadLifetime(JsonElement expiresIn, string field, TimeSpan defaultLifetime, string credentialName)
    {
        // The shared rule: grouped, non-numeric, non-finite and negative values reject through
        // the IdP-failure path, nothing cached. Zero and the empty string fall back to
        // DefaultLifetime with one warning per credential; JSON null and other non-number
        // kinds count as absent and fall back silently.
        var (kind, seconds) = VendorLifetime.Classify(expiresIn);
        if (VendorLifetime.Rejection(kind, $"The token-exchange endpoint for credential '{credentialName}'", field) is { } rejection)
        {
            throw rejection;
        }

        switch (kind)
        {
            case LifetimeKind.Empty:
                LogEmptyLifetime(field, credentialName);
                return defaultLifetime;
            case LifetimeKind.Zero:
                LogZeroLifetime(field, credentialName);
                return defaultLifetime;
            case LifetimeKind.Positive:
                return CapLifetime(seconds, field, credentialName);
            default:
                return defaultLifetime;
        }
    }

    private TimeSpan CapLifetime(double seconds, string field, string credentialName)
    {
        var lifetime = VendorLifetime.Cap(seconds, out var capped);
        if (capped && _logger is not null && _cappedLifetimeLogged.First(credentialName))
        {
            _logger.LogWarning(
                "The token-exchange endpoint for credential '{Credential}' returned a '{Field}' longer than 24 hours; the token is cached for 24 hours.",
                credentialName,
                field);
        }

        return lifetime;
    }

    private void LogZeroLifetime(string field, string credentialName)
    {
        // Some IdPs send 0 to mean "no stated expiry": serving DefaultLifetime is intended
        // (rejecting would break them), but the credential deserves one loud notice.
        if (_logger is null || !_zeroLifetimeLogged.First(credentialName))
        {
            return;
        }

        _logger.LogWarning(
            "The token-exchange endpoint for credential '{Credential}' returned '{Field}' 0; the token is cached for the configured DefaultLifetime.",
            credentialName,
            field);
    }

    private void LogEmptyLifetime(string field, string credentialName)
    {
        // Present-but-empty is how some gateways render "no stated expiry": it means absent,
        // but the credential deserves one loud notice, like zero.
        if (_logger is null || !_emptyLifetimeLogged.First(credentialName))
        {
            return;
        }

        _logger.LogWarning(
            "The token-exchange endpoint for credential '{Credential}' returned an empty '{Field}' value; the token is cached for the configured DefaultLifetime.",
            credentialName,
            field);
    }
}

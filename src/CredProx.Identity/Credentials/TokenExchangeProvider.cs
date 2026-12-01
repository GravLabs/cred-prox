using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Text;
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
/// right per-user entry) and attached to the request; the inbound token is never cached,
/// logged, or forwarded.
/// </summary>
/// <remarks>
/// Validation runs on every request (the subject must be non-forgeable before it keys the
/// cache); the discovery/JWKS documents are fetched lazily and cached with key rotation,
/// the JwtBearer way. A rejected inbound token fails as
/// <see cref="InboundTokenRejectedException"/> (401); an exchange-endpoint failure fails as
/// <see cref="InvalidOperationException"/> (502, negative-cached). Messages never contain
/// token values or response bodies.
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class TokenExchangeProvider : ICredentialProvider<TokenExchangeOptions>
{
    private const string Rfc8693Grant = "urn:ietf:params:oauth:grant-type:token-exchange";
    private const string AccessTokenTokenType = "urn:ietf:params:oauth:token-type:access_token";

    // M38 C: the upper cap on any vendor-stated lifetime (same fixed rule as the OAuth and
    // JWT providers). Caching less than the vendor asked for is safe; caching more than a day
    // is unbounded. Cap the SECONDS before TimeSpan.FromSeconds so values that overflow a
    // TimeSpan (1e12 s = 1e19 ticks > MaxTicks, and 1e300) clamp instead of throwing.
    private static readonly TimeSpan MaxLifetime = TimeSpan.FromHours(24);

    private readonly ITokenCache _cache;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TimeProvider _time;
    private readonly ILogger<TokenExchangeProvider>? _logger;
    private readonly JsonWebTokenHandler _handler = new();

    // M38 B: an empty 'expires_in' means "no stated expiry" (absent), but the credential
    // deserves one loud notice — the OAuth zero-lifetime rule (LogZeroLifetime) mirrored.
    private readonly ConcurrentDictionary<string, byte> _emptyLifetimeLogged = new();
    // M38 C: one notice per credential for a lifetime clamped to 24 h.
    private readonly ConcurrentDictionary<string, byte> _cappedLifetimeLogged = new();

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
    /// Optional log for per-credential lifetime notices (the empty-<c>expires_in</c> warning);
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

        var subject = await ValidateAndGetSubjectAsync(options, secrets, context, inbound, cancellationToken)
            .ConfigureAwait(false);

        // Per-user cache key (§3.6): the subject is an identifier, not a secret; the
        // raw inbound token never enters the key. Record it so refresh-on-401
        // invalidates this exact entry. Both fields are length-prefixed so a stored
        // composite cannot be re-split into a (partition, subject) pair belonging to
        // somebody else: a partition or subject that contains "|u:" stays safe.
        var cachePartition = context.Partition is null
            ? "u:" + subject
            : $"p:{context.Partition.Length}:{context.Partition}|u:{subject.Length}:{subject}";
        context.CachePartition = cachePartition;

        return await _cache
            .GetTokenAsync(
                context.CredentialName,
                cachePartition,
                ct => ExchangeAsync(context.CredentialName, context.Partition, options, secrets, inbound, ct),
                cancellationToken)
            .ConfigureAwait(false);
    }

    private async ValueTask<string> ValidateAndGetSubjectAsync(
        TokenExchangeOptions options,
        ISecretAccessor secrets,
        CredentialRequestContext context,
        string inbound,
        CancellationToken cancellationToken)
    {
        var audience = await ExpandRequired(options.InboundAudience!, context.Partition, secrets, cancellationToken)
            .ConfigureAwait(false);

        IEnumerable<SecurityKey>? signingKeys;
        string? issuer = options.Issuer;
        string? directJwksUri = null;
        if (!string.IsNullOrEmpty(options.Authority))
        {
            var authority = await ExpandRequired(options.Authority!, context.Partition, secrets, cancellationToken)
                .ConfigureAwait(false);
            var manager = CreateOidcManager(authority, options.Connection, options.RequireHttpsMetadata);
            var oidc = await GetConfigurationAsync(manager, "authority", cancellationToken).ConfigureAwait(false);
            signingKeys = oidc.SigningKeys;
            issuer ??= oidc.Issuer;
        }
        else
        {
            directJwksUri = await ExpandRequired(options.JwksUri!, context.Partition, secrets, cancellationToken)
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
        if (!result.IsValid)
        {
            // A key-not-found in direct-JWKS mode is usually rotation: evict so the next
            // request refetches. The reported kind is still "signature" for this request.
            if (directJwksUri is not null && result.Exception is SecurityTokenSignatureKeyNotFoundException)
            {
                _directJwks.TryRemove((directJwksUri, options.RequireHttpsMetadata), out _);
            }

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

        return subject;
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
            // sees and names (M45 security finding F-1) — the success shape and the failure
            // wrapping stay byte-identical to the previous fetch.
            using var request = new HttpRequestMessage(HttpMethod.Get, jwksUri);
            var configured = request.RequestUri;
            using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if ((int)response.StatusCode is >= 300 and < 400
                || IdentityRedirectGuard.WasRedirected(request, configured))
            {
                throw new InvalidOperationException(
                    $"The token-exchange JWKS '{jwksUri}' answered with a redirect "
                    + $"(HTTP {(int)response.StatusCode}); CredProx never follows redirects for credential acquisition.");
            }

            if (IdentityRedirectGuard.EndsElsewhere(response, configured))
            {
                // M45 security finding R-1: the response stamps an effective request
                // URI at another address than the configured JWKS address — the status
                // is named, never a body.
                throw new InvalidOperationException(
                    $"The token-exchange JWKS '{jwksUri}' did not end at its configured address "
                    + $"(HTTP {(int)response.StatusCode}); CredProx never accepts a credential response from another address.");
            }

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
            var requestedAudience = await ExpandRequired(options.RequestedAudience, partition, secrets, cancellationToken)
                .ConfigureAwait(false);
            // RFC 8693 §2.1 names this parameter `audience` (Keycloak rejects `aud`).
            form.Add(new KeyValuePair<string, string>("audience", requestedAudience));
        }

        if (!string.IsNullOrEmpty(options.Act))
        {
            form.Add(new KeyValuePair<string, string>("act", options.Act));
        }

        if (options.Scope is { Length: > 0 })
        {
            var scope = await ExpandRequired(options.Scope, partition, secrets, cancellationToken).ConfigureAwait(false);
            form.Add(new KeyValuePair<string, string>("scope", scope));
        }

        var clientId = await ExpandRequired(options.ClientId!, partition, secrets, cancellationToken).ConfigureAwait(false);
        var clientSecret = await Expand(options.ClientSecret, partition, secrets, cancellationToken)
            .ConfigureAwait(false);

        if (options.ClientAuthentication == OAuthClientAuthentication.BasicHeader)
        {
            var pair = Encoding.UTF8.GetBytes($"{clientId}:{clientSecret}");
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic", Convert.ToBase64String(pair));
        }
        else
        {
            if (clientId is not null)
            {
                form.Add(new KeyValuePair<string, string>("client_id", clientId));
            }

            if (clientSecret is not null)
            {
                form.Add(new KeyValuePair<string, string>("client_secret", clientSecret));
            }
        }

        request.Content = new FormUrlEncodedContent(form);

        var client = _httpClientFactory.CreateClient(CredProxHttpClientNames.ForConnection(options.Connection));
        var configured = request.RequestUri;
        using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);

        if ((int)response.StatusCode is >= 300 and < 400 || IdentityRedirectGuard.WasRedirected(request, configured))
        {
            // M45 security finding F-1: a redirect off the configured exchange endpoint is
            // a refusal — the status is named, never a target URL or the response body.
            throw new InvalidOperationException(
                $"The token-exchange endpoint for credential '{credentialName}' answered with a redirect "
                + $"(HTTP {(int)response.StatusCode}); CredProx never follows redirects for credential acquisition.");
        }

        if (IdentityRedirectGuard.EndsElsewhere(response, configured))
        {
            // M45 security finding R-1: the response stamps an effective request URI
            // at another address than the configured endpoint — the status is named,
            // never a target URL or body.
            throw new InvalidOperationException(
                $"The token-exchange endpoint for credential '{credentialName}' did not end at its configured address "
                + $"(HTTP {(int)response.StatusCode}); CredProx never accepts a credential response from another address.");
        }

        if (!response.IsSuccessStatusCode)
        {
            // The IdP error body may echo request fragments (including the assertion);
            // never include it. The kind of failure is the status code alone.
            throw new InvalidOperationException(
                $"The token-exchange endpoint for credential '{credentialName}' failed with HTTP {(int)response.StatusCode}.");
        }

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
                lifetime = ReadLifetime(expiresIn, options.DefaultLifetime, credentialName, this);
            }
        }
        catch (Exception ex) when (ex is (JsonException or InvalidOperationException or FormatException or OverflowException)
            and not OAuthClientCredentialsProvider.NegativeExpiresInRejectedException
            and not OAuthClientCredentialsProvider.InvalidExpiresInRejectedException)
        {
            throw new InvalidOperationException(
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
            return await ExpandRequired(options.TokenEndpoint, partition, secrets, cancellationToken).ConfigureAwait(false);
        }

        // Authority mode: the discovered token_endpoint.
        var authority = await ExpandRequired(options.Authority!, partition, secrets, cancellationToken)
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
    // keys and forge a token CredProx will exchange. RequireHttpsMetadata (default true,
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

    private static async ValueTask<string?> Expand(
        string? template,
        string? partition,
        ISecretAccessor secrets,
        CancellationToken cancellationToken)
        => template is null
            ? null
            : await TemplateExpander.ExpandAsync(template, partition, secrets, cancellationToken).ConfigureAwait(false);

    // For fields the startup validator guarantees non-empty; the expander itself never
    // returns null for a non-null template.
    private static async ValueTask<string> ExpandRequired(
        string template,
        string? partition,
        ISecretAccessor secrets,
        CancellationToken cancellationToken)
        => await TemplateExpander.ExpandAsync(template, partition, secrets, cancellationToken).ConfigureAwait(false);

    private static string ReadRequiredString(JsonElement root, string property)
    {
        if (!root.TryGetProperty(property, out var element) ||
            element.ValueKind != JsonValueKind.String ||
            element.GetString() is not { Length: > 0 } value)
        {
            throw new InvalidOperationException($"The token response is missing the '{property}' value.");
        }

        return value;
    }

    private static TimeSpan ReadLifetime(
        JsonElement expiresIn,
        TimeSpan defaultLifetime,
        string credentialName,
        TokenExchangeProvider provider)
    {
        // OAuth's rule verbatim. Parse
        // with the canonical JSON-number grammar — invariant culture, no thousands grouping — and
        // reject the protocol violations through the IdP-failure path: non-finite, thousands-grouped
        // and any other non-empty non-numeric string throw InvalidExpiresInRejectedException,
        // negatives throw NegativeExpiresInRejectedException — nothing cached, the message names the
        // field and the credential id, never the value or the token. Zero keeps the documented
        // DefaultLifetime fallback (M33), and JSON null or any other non-number kind is simply
        // absent. The empty string is absent too — but it is a vendor telling us it tried to state
        // a lifetime and said nothing, so it falls back WITH one warning per credential (M38 B).
        if (expiresIn.ValueKind == JsonValueKind.String && string.IsNullOrEmpty(expiresIn.GetString()))
        {
            provider.LogEmptyLifetime(credentialName);
            return defaultLifetime;
        }

        var text = expiresIn.ValueKind == JsonValueKind.String ? expiresIn.GetString() : null;
        double? seconds = expiresIn.ValueKind switch
        {
            JsonValueKind.Number => expiresIn.GetDouble(),
            JsonValueKind.String when double.TryParse(
                text, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed) => parsed,
            // Unmistakably meant as a number, parseable only via thousands grouping; accepting it
            // would make the cached lifetime culture-dependent (the OAuth rule, mirrored).
            JsonValueKind.String when IsGroupedNumber(text) => throw new OAuthClientCredentialsProvider.InvalidExpiresInRejectedException(
                $"The token-exchange endpoint for credential '{credentialName}' returned a thousands-grouped 'expires_in' value; the token response was rejected."),
            // A non-empty string that is not a JSON number in any culture ("abc", "0x10",
            // non-ASCII digits) is a protocol violation, not a silent DefaultLifetime.
            JsonValueKind.String => throw new OAuthClientCredentialsProvider.InvalidExpiresInRejectedException(
                $"The token-exchange endpoint for credential '{credentialName}' returned an unusable 'expires_in' string; the token response was rejected."),
            _ => null,
        };

        if (seconds is double value)
        {
            if (!double.IsFinite(value))
            {
                // RFC 6749 counts seconds: Infinity/NaN are not lifetimes.
                throw new OAuthClientCredentialsProvider.InvalidExpiresInRejectedException(
                    $"The token-exchange endpoint for credential '{credentialName}' returned a non-finite 'expires_in' value; the token response was rejected.");
            }

            if (value < 0)
            {
                throw new OAuthClientCredentialsProvider.NegativeExpiresInRejectedException(
                    $"The token-exchange endpoint for credential '{credentialName}' returned a negative 'expires_in' value; the token response was rejected.");
            }

            if (value > 0)
            {
                return provider.CapLifetime(value, credentialName); // M38 C: the 24 h cap
            }
        }

        // Zero or absent by here (the empty string already warned and returned above; every other
        // non-empty string either parsed or threw).
        return defaultLifetime;
    }

    private TimeSpan CapLifetime(double seconds, string credentialName)
    {
        // M38 C: any accepted lifetime above 24 h is capped (early refresh only re-mints). The
        // comparison is on the SECONDS so a value too large for a TimeSpan (1e12 s = 1e19 ticks >
        // MaxTicks, 1e300) is capped BEFORE TimeSpan.FromSeconds — no OverflowException, no
        // generic malformed-response re-wrap. One loud notice per credential (the zero/empty
        // rule mirrored).
        if (seconds <= MaxLifetime.TotalSeconds)
        {
            return TimeSpan.FromSeconds(seconds);
        }

        if (_logger is not null && _cappedLifetimeLogged.TryAdd(credentialName, 0))
        {
            _logger.LogWarning(
                "The token-exchange endpoint for credential '{Credential}' returned an 'expires_in' longer than 24 hours; the token is cached for 24 hours.",
                credentialName);
        }

        return MaxLifetime;
    }

    private void LogEmptyLifetime(string credentialName)
    {
        // Some vendors send "" to mean "no stated expiry" — serving DefaultLifetime is the
        // documented behaviour (M38 B: "" is absent), but an empty lifetime field deserves one
        // loud notice per credential, exactly like the OAuth zero-lifetime rule it mirrors.
        if (_logger is null || !_emptyLifetimeLogged.TryAdd(credentialName, 0))
        {
            return;
        }

        _logger.LogWarning(
            "The token-exchange endpoint for credential '{Credential}' returned an empty 'expires_in' value; the token is cached for the configured DefaultLifetime.",
            credentialName);
    }

    private static bool IsGroupedNumber(string? text) =>
        double.TryParse(text, NumberStyles.Float | NumberStyles.AllowThousands, CultureInfo.InvariantCulture, out _);
}

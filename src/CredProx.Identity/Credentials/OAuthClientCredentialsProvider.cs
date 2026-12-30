using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using CredProx.Abstractions;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// The built-in <c>OAuthClientCredentials</c> provider:
/// client credentials grant against the configured token endpoint, with Basic-header or
/// form-body client authentication, optional scope and audience, and the token cached per
/// <c>(credential, partition)</c> through <see cref="ITokenCache"/>. A non-2xx response or a
/// malformed token body fails as <see cref="InvalidOperationException"/> — the core turns
/// that into <c>credprox.credential_unavailable</c> (502) without forwarding. A negative
/// <c>expires_in</c>, a non-finite one (the names <c>Infinity</c>, <c>-Infinity</c>, <c>NaN</c>
/// in a string) or a thousands-grouped one are treated the same way (protocol
/// violations, nothing cached), as is any other non-empty string that is not a number. An absent,
/// empty or zero <c>expires_in</c>, or one that is neither a number nor a string, falls back to
/// <see cref="OAuthClientCredentialsOptions.DefaultLifetime"/>
/// (zero and empty each log one warning per credential), and a lifetime over 24 hours is
/// capped at 24 hours with one warning per credential: the lifetime rule every token
/// provider shares. String <c>expires_in</c> parses with the canonical
/// JSON-number grammar (<see cref="NumberStyles.Float"/>, <see cref="CultureInfo.InvariantCulture"/>)
/// so the cached lifetime never depends on the machine's current culture. Error messages
/// never contain secret values or response bodies. <c>TokenEndpoint</c>, <c>ClientId</c>
/// and <c>ClientSecret</c> accept the template forms (<c>{partition}</c> and secret
/// references), so one credential can serve per-partition vendor accounts.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class OAuthClientCredentialsProvider : ICredentialProvider<OAuthClientCredentialsOptions>
{
    /// <summary>
    /// The name of the HttpClient used for token calls — the shared
    /// <see cref="CredProxHttpClientNames.TokenClient"/> name, kept as this provider's
    /// own constant for callers that register the client alongside it.
    /// </summary>
    public const string HttpClientName = CredProxHttpClientNames.TokenClient;

    private readonly ITokenCache _cache;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly TimeProvider _time;
    private readonly ILogger<OAuthClientCredentialsProvider>? _logger;
    private readonly OnceGate _zeroLifetimeLogged = new();
    private readonly OnceGate _emptyLifetimeLogged = new();
    private readonly OnceGate _cappedLifetimeLogged = new();

    /// <summary>Creates the provider.</summary>
    /// <param name="cache">The token cache keyed by <c>(credential, partition)</c>.</param>
    /// <param name="httpClientFactory">The factory for token-endpoint clients.</param>
    /// <param name="time">The time source for expiry decisions.</param>
    public OAuthClientCredentialsProvider(
        ITokenCache cache,
        IHttpClientFactory httpClientFactory,
        TimeProvider time)
        : this(cache, httpClientFactory, time, logger: null)
    {
    }

    /// <summary>Creates the provider with logging for the lifetime notices.</summary>
    /// <param name="cache">The token cache keyed by <c>(credential, partition)</c>.</param>
    /// <param name="httpClientFactory">The factory for token-endpoint clients.</param>
    /// <param name="time">The time source for expiry decisions.</param>
    /// <param name="logger">Logs the zero, empty and capped lifetime notices once per credential.</param>
    public OAuthClientCredentialsProvider(
        ITokenCache cache,
        IHttpClientFactory httpClientFactory,
        TimeProvider time,
        ILogger<OAuthClientCredentialsProvider>? logger)
    {
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _httpClientFactory = httpClientFactory ?? throw new ArgumentNullException(nameof(httpClientFactory));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _logger = logger;
    }

    /// <inheritdoc />
    public string Type => "OAuthClientCredentials";

    /// <inheritdoc />
    public ValueTask<string> GetCredentialAsync(
        OAuthClientCredentialsOptions options,
        ISecretAccessor secrets,
        CredentialRequestContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(secrets);
        ArgumentNullException.ThrowIfNull(context);

        return _cache.GetTokenAsync(
            context.CredentialName,
            context.Partition,
            ct => FetchAsync(context.CredentialName, context.Partition, options, secrets, ct),
            cancellationToken,
            OptionsFingerprint.ForBound(options, static o => Fingerprint(o)));
    }

    private async ValueTask<(string Value, DateTimeOffset ExpiresAt)> FetchAsync(
        string credentialName,
        string? partition,
        OAuthClientCredentialsOptions options,
        ISecretAccessor secrets,
        CancellationToken cancellationToken)
    {
        // The template forms, same expansion as LoginExchange: {partition} first
        // then secret references — so one credential can serve per-partition vendor
        // accounts (E7: two callers, two vendor accounts, one route). The cache key
        // already includes the partition, so each account's token caches separately.
        var tokenEndpoint = options.TokenEndpoint is null
            ? null
            : await TemplateExpander.ExpandAsync(options.TokenEndpoint, partition, secrets, cancellationToken)
                .ConfigureAwait(false);
        var clientId = options.ClientId is null
            ? null
            : await TemplateExpander.ExpandAsync(options.ClientId, partition, secrets, cancellationToken)
                .ConfigureAwait(false);
        var clientSecret = options.ClientSecret is null
            ? null
            : await TemplateExpander.ExpandAsync(options.ClientSecret, partition, secrets, cancellationToken)
                .ConfigureAwait(false);

        var request = new HttpRequestMessage(HttpMethod.Post, tokenEndpoint);

        var form = new List<KeyValuePair<string, string>>
        {
            new("grant_type", "client_credentials"),
        };

        if (!string.IsNullOrEmpty(options.Scope))
        {
            form.Add(new KeyValuePair<string, string>("scope", options.Scope));
        }

        if (!string.IsNullOrEmpty(options.Audience))
        {
            form.Add(new KeyValuePair<string, string>("audience", options.Audience));
        }

        if (options.ClientAuthentication == OAuthClientAuthentication.BasicHeader)
        {
            // RFC 6749 §2.3.1: both halves are form-encoded before the colon.
            var pair = Encoding.UTF8.GetBytes(
                $"{Uri.EscapeDataString(clientId ?? string.Empty)}:{Uri.EscapeDataString(clientSecret ?? string.Empty)}");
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
        using var response = await CredentialEndpoint.SendAsync(
                client, request, $"The OAuth token endpoint for credential '{credentialName}'", cancellationToken)
            .ConfigureAwait(false);

        var json = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        string accessToken;
        TimeSpan lifetime;
        try
        {
            using var document = JsonDocument.Parse(json);
            accessToken = ReadRequiredString(document.RootElement, "access_token");

            lifetime = options.DefaultLifetime;
            if (document.RootElement.TryGetProperty("expires_in", out var expiresIn))
            {
                lifetime = ReadLifetime(expiresIn, options.DefaultLifetime, credentialName);
            }
        }
        catch (Exception ex) when (ex is JsonException or FormatException or OverflowException
            or (InvalidOperationException
                and not NegativeExpiresInRejectedException
                and not InvalidExpiresInRejectedException
                and not TokenValidationException))
        {
            // The body may echo request fragments; never include it in the error.
            throw new TokenValidationException(
                $"The OAuth token endpoint for credential '{credentialName}' returned a malformed token response.", ex);
        }

        return (accessToken, _time.GetUtcNow() + lifetime);
    }

    // Every option that decides which token the vendor issues, or to whom. The client
    // secret enters only through SecretField: a reference by name, a literal as a marker,
    // since the fingerprint is stored and a literal could be recovered from it. Left out: DefaultLifetime (cache lifetime), Partition (the
    // partition value is already part of the cache key) and TokenTypeName (attachment only).
    internal static string Fingerprint(OAuthClientCredentialsOptions options) =>
        OptionsFingerprint.Compute(
            options.TokenEndpoint,
            options.ClientAuthentication.ToString(),
            options.ClientId,
            OptionsFingerprint.SecretField(options.ClientSecret),
            options.Scope,
            options.Audience,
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

    private TimeSpan ReadLifetime(JsonElement expiresIn, TimeSpan defaultLifetime, string credentialName)
    {
        // Every protocol violation (grouped, non-numeric, non-finite, negative) rejects through
        // the documented IdP-failure path: nothing cached, and caching the token a negative
        // value stamps would serve a guaranteed vendor 401. The empty string and zero are how
        // some IdPs say "no stated expiry": DefaultLifetime, with one warning per credential.
        var (kind, seconds) = VendorLifetime.Classify(expiresIn);
        if (VendorLifetime.Rejection(kind, $"The OAuth token endpoint for credential '{credentialName}'", "expires_in") is { } rejection)
        {
            throw rejection;
        }

        switch (kind)
        {
            case LifetimeKind.Empty:
                LogEmptyLifetime(credentialName);
                return defaultLifetime;
            case LifetimeKind.Zero:
                LogZeroLifetime(credentialName);
                return defaultLifetime;
            case LifetimeKind.Positive:
                return CapLifetime(seconds, credentialName);
            default:
                return defaultLifetime;
        }
    }

    private TimeSpan CapLifetime(double seconds, string credentialName)
    {
        var lifetime = VendorLifetime.Cap(seconds, out var capped);
        if (capped && _logger is not null && _cappedLifetimeLogged.First(credentialName))
        {
            _logger.LogWarning(
                "The OAuth token endpoint for credential '{Credential}' returned an 'expires_in' longer than 24 hours; the token is cached for 24 hours.",
                credentialName);
        }

        return lifetime;
    }

    private void LogZeroLifetime(string credentialName)
    {
        // Some IdPs send 0 to mean "no stated expiry" - serving DefaultLifetime is intended
        // (rejecting would break them), but the credential deserves one loud notice.
        if (_logger is null || !_zeroLifetimeLogged.First(credentialName))
        {
            return;
        }

        _logger.LogWarning(
            "The OAuth token endpoint for credential '{Credential}' returned 'expires_in' 0; the token is cached for the configured DefaultLifetime.",
            credentialName);
    }

    private void LogEmptyLifetime(string credentialName)
    {
        // Present-but-empty is how some gateways render "no stated expiry": it means
        // absent - DefaultLifetime - but the credential deserves one loud notice, the
        // zero-lifetime rule beside it mirrored.
        if (_logger is null || !_emptyLifetimeLogged.First(credentialName))
        {
            return;
        }

        _logger.LogWarning(
            "The OAuth token endpoint for credential '{Credential}' returned an empty 'expires_in' value; the token is cached for the configured DefaultLifetime.",
            credentialName);
    }
}

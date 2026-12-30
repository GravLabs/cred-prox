using System.Diagnostics.CodeAnalysis;
using Azure.Core;
using CredProx.Abstractions;
using Microsoft.Extensions.Logging;

namespace CredProx;

/// <summary>
/// The add-on <c>TokenCredential</c> provider: wraps an
/// <c>Azure.Core.TokenCredential</c> — a managed identity, workload identity, or anything
/// else implementing the Azure.Core abstraction. The token is cached per
/// <c>(credential, partition)</c> through <see cref="ITokenCache"/> until its
/// <see cref="AccessToken.ExpiresOn"/>, capped at 24 hours from now like every other token
/// provider's lifetime (one warning per credential when the cap applies). Failures surface as
/// <see cref="InvalidOperationException"/> naming only the exception type — credential
/// pipeline errors can echo request fragments, so messages never carry them.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class AzureTokenCredentialProvider : ICredentialProvider<TokenCredentialOptions>
{
    private readonly ITokenCache _cache;
    private readonly TokenCredential _credential;
    private readonly TimeProvider _time;
    private readonly ILogger<AzureTokenCredentialProvider>? _logger;
    private readonly OnceGate _cappedLifetimeLogged = new();

    /// <summary>Creates the provider on the system clock.</summary>
    /// <param name="cache">The token cache keyed by <c>(credential, partition)</c>.</param>
    /// <param name="credential">The Azure token credential to exchange for tokens.</param>
    public AzureTokenCredentialProvider(ITokenCache cache, TokenCredential credential)
        : this(cache, credential, TimeProvider.System, logger: null)
    {
    }

    /// <summary>Creates the provider.</summary>
    /// <param name="cache">The token cache keyed by <c>(credential, partition)</c>.</param>
    /// <param name="credential">The Azure token credential to exchange for tokens.</param>
    /// <param name="time">The time source for the 24-hour lifetime cap.</param>
    public AzureTokenCredentialProvider(ITokenCache cache, TokenCredential credential, TimeProvider time)
        : this(cache, credential, time, logger: null)
    {
    }

    /// <summary>Creates the provider with logging for the 24-hour lifetime cap.</summary>
    /// <param name="cache">The token cache keyed by <c>(credential, partition)</c>.</param>
    /// <param name="credential">The Azure token credential to exchange for tokens.</param>
    /// <param name="time">The time source for the 24-hour lifetime cap.</param>
    /// <param name="logger">Logs the lifetime cap once per credential.</param>
    public AzureTokenCredentialProvider(
        ITokenCache cache,
        TokenCredential credential,
        TimeProvider time,
        ILogger<AzureTokenCredentialProvider>? logger)
    {
        _cache = cache ?? throw new ArgumentNullException(nameof(cache));
        _credential = credential ?? throw new ArgumentNullException(nameof(credential));
        _time = time ?? throw new ArgumentNullException(nameof(time));
        _logger = logger;
    }

    /// <inheritdoc />
    public string Type => "TokenCredential";

    /// <inheritdoc />
    public ValueTask<string> GetCredentialAsync(
        TokenCredentialOptions options,
        ISecretAccessor secrets,
        CredentialRequestContext context,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(context);

        return _cache.GetTokenAsync(
            context.CredentialName,
            context.Partition,
            ct => FetchAsync(context.CredentialName, options.Scope, ct),
            cancellationToken,
            OptionsFingerprint.ForBound(options, static o => Fingerprint(o)));
    }

    // The scope is the only option the minted token depends on: a reload that changes it
    // must miss the cache instead of serving the token minted for the old scope.
    internal static string Fingerprint(TokenCredentialOptions options) =>
        OptionsFingerprint.Compute(options.Scope);

    private async ValueTask<(string Value, DateTimeOffset ExpiresAt)> FetchAsync(
        string credentialName,
        string scope,
        CancellationToken cancellationToken)
    {
        AccessToken token;
        try
        {
            token = await _credential
                .GetTokenAsync(new TokenRequestContext([scope]), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"The Azure token credential for credential '{credentialName}' failed: {ex.GetType().Name}.", ex);
        }

        // ExpiresOn is an absolute instant; the cap bounds it like any vendor lifetime, so a
        // token stated to live for days is still re-minted within a day.
        var expiresAt = VendorLifetime.CapAbsolute(token.ExpiresOn, _time.GetUtcNow(), out var capped);
        if (capped && _logger is not null && _cappedLifetimeLogged.First(credentialName))
        {
            _logger.LogWarning(
                "The Azure token credential for credential '{Credential}' returned an expiry more than 24 hours out; the token is cached for 24 hours.",
                credentialName);
        }

        return (token.Token, expiresAt);
    }
}

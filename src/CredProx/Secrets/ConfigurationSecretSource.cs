using System.Collections.Immutable;
using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;

namespace CredProx;

/// <summary>
/// The built-in <see cref="ISecretSource"/>: resolves <c>secret:&lt;name&gt;</c> references
/// from the <c>CredProx:Secrets</c> configuration section, which covers environment variables
/// (<c>CredProx__Secrets__&lt;name&gt;</c>), user-secrets and Key Vault pulled in through a
/// configuration provider. Values resolve from a snapshot the source keeps current itself
/// (<see cref="IConfigurationBackedSecretSource.CaptureConfigurationValues"/>), never from the
/// live configuration: each capture records the configuration's reload token, and every read
/// recaptures first if that token has fired - change-callback order never decides what a read
/// resolves. The token fires only when the configuration reloaded; the shape that starves
/// minting - a file whose parse failed, data cleared, no signal fired - fires nothing, so on a
/// failed load, the previous registry AND its secrets are kept. Rotation and deliberate removal
/// through a good reload take effect at that reload; a reload where a registry fails to rebind
/// still advances the snapshot to the new complete values - intended, since the old secret may
/// already be revoked and this is what live reads did. <see cref="GetChangeToken"/> still fires
/// on every configuration reload.
/// </summary>
[Experimental("CREDPROX001")]
internal sealed class ConfigurationSecretSource : ISecretSource, IConfigurationBackedSecretSource
{
    /// <summary>The configuration section that holds secret values, keyed by reference name.</summary>
    public const string SecretsSection = "CredProx:Secrets";

    private readonly IConfiguration _configuration;
    private volatile ImmutableDictionary<string, string?> _captured =
        ImmutableDictionary<string, string?>.Empty.WithComparers(StringComparer.OrdinalIgnoreCase);

    // The token the current snapshot was captured WITH: a read
    // that finds it fired recaptures before answering, so correctness never depends on which
    // change-token callback ran first - CancellationTokenSource runs them in REVERSE
    // registration order, which puts this source's own callback after every watcher.
    private IChangeToken _capturedToken = NeverToken.Instance;
    private CancellationTokenSource _reloadCts = new();
    private readonly ConfigurationCompleteness _completeness;

    /// <summary>
    /// Creates the source over the given configuration root and captures its current values.
    /// </summary>
    /// <param name="configuration">The application configuration.</param>
    /// <param name="completenessLogger">
    /// Logger for the completeness hold (see <see cref="ConfigurationCompleteness"/>), which
    /// freezes this snapshot while a watched configuration file fails to load.
    /// </param>
    public ConfigurationSecretSource(
        IConfiguration configuration,
        ILogger<ConfigurationCompleteness>? completenessLogger = null)
    {
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _completeness = new ConfigurationCompleteness(
            configuration,
            completenessLogger ?? NullLogger<ConfigurationCompleteness>.Instance);

        // The constructor capture pairs the startup values with the token current at that
        // moment; from then on the pairing token decides when a read recaptures.
        CaptureConfigurationValues();

        // ChangeToken.OnChange re-arms itself, so this keeps firing across reloads. The
        // registration lives as long as this singleton source.
        _ = ChangeToken.OnChange(_configuration.GetReloadToken, RaiseChanged);
    }

    /// <inheritdoc />
    public string Scheme => SecretReferences.Prefix[..^1];

    /// <inheritdoc />
    public ValueTask<string?> GetSecretAsync(string name, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);

        // Order-independent freshness: if the configuration
        // reloaded since this snapshot was captured, recapture before answering. A fired
        // pairing token is the proof the configuration reloaded - the failed-parse shape
        // fires nothing, so a failed load keeps serving the previous values with the
        // previous registry.
        if (Volatile.Read(ref _capturedToken).HasChanged)
        {
            CaptureConfigurationValues();
        }

        _captured.TryGetValue(name, out var value);
        return new ValueTask<string?>(value);
    }

    /// <inheritdoc />
    public IChangeToken GetChangeToken() => new CancellationChangeToken(Volatile.Read(ref _reloadCts).Token);

    IConfiguration IConfigurationBackedSecretSource.Configuration => _configuration;

    ConfigurationCompleteness IConfigurationBackedSecretSource.Completeness => _completeness;

    /// <inheritdoc />
    public void CaptureConfigurationValues()
    {
        // Completeness hold: while a watched configuration
        // file failed to load, the live configuration is partial - capturing it would push
        // gutted values into the snapshot the kept registries resolve. The previous snapshot
        // stands until the file loads cleanly again.
        // Check, read, check again: a file failing while the values are read leaves them
        // partial, and that capture is discarded.
        if (!_completeness.BeginBind(out var completenessStamp))
        {
            return;
        }

        // Pair the token BEFORE reading the values: a reload landing between the two leaves
        // the paired token already fired, and the next read recaptures. The safe direction
        // is one extra recapture, never a missed one.
        var pairedToken = _configuration.GetReloadToken();

        var captured = ImmutableDictionary.CreateBuilder<string, string?>(StringComparer.OrdinalIgnoreCase);
        foreach (var child in _configuration.GetSection(SecretsSection).GetChildren())
        {
            captured[child.Key] = child.Value;
        }

        if (!_completeness.BindStillValid(completenessStamp))
        {
            return;
        }

        _captured = captured.ToImmutable();
        Volatile.Write(ref _capturedToken, pairedToken);
    }

    // The pre-capture stand-in: never fires, so the constructor's real capture is the
    // first pairing that counts.
    private sealed class NeverToken : IChangeToken
    {
        public static readonly NeverToken Instance = new();

        public bool ActiveChangeCallbacks => false;

        public bool HasChanged => false;

        public IDisposable RegisterChangeCallback(Action<object?> callback, object? state)
            => NoopRegistration.Instance;

        private sealed class NoopRegistration : IDisposable
        {
            public static readonly NoopRegistration Instance = new();

            public void Dispose()
            {
            }
        }
    }

    private void RaiseChanged()
    {
        // Eager refresh. Registration order cannot be relied on (this callback, registered
        // in the constructor, runs AFTER every watcher on the root's token), so reads check
        // the pairing token too; this callback only keeps the common path off the recapture.
        CaptureConfigurationValues();

        // The previous source is intentionally not disposed: a consumer may be constructing
        // a CancellationChangeToken from its token right now, and registering a callback on
        // a disposed source would throw. Reloads are rare, so the leak is bounded.
        Interlocked.Exchange(ref _reloadCts, new CancellationTokenSource()).Cancel();
    }
}

/// <summary>
/// Internal marker for a secret source whose values come from a configuration root: the
/// root's reload token already IS that source's change signal. A consumer that watches
/// both the source and that same root must register only one watch, or every reload
/// arrives twice. Deliberately internal — third-party sources keep the general shape of
/// two independent signals, and see <c>CallerRegistryProvider</c> for how a host with one
/// handles a reload that presents a fresh signal to the second watch. The capture member
/// keeps the source's resolved snapshot current: the source itself recaptures eagerly in
/// its own reload callback and, because callback order proves nothing, on every read that
/// finds the pairing token fired - the source owns the capture, no registry drives it.
/// </summary>
internal interface IConfigurationBackedSecretSource
{
    /// <summary>The root this source reads its values from.</summary>
    IConfiguration Configuration { get; }

    /// <summary>
    /// The completeness hold over that root: registries ask it before rebinding and this
    /// source asks it before capturing, so a failed file load freezes both the registries
    /// and the snapshot until it loads cleanly again.
    /// </summary>
    ConfigurationCompleteness Completeness { get; }

    /// <summary>
    /// Re-captures the root's current secret values as the new resolved snapshot, paired
    /// with the root's reload token. The source calls it in its own reload callback and on
    /// a read that finds the pairing token fired. A reload that fails to parse fires no
    /// token, so a failed load advances nothing and the previous registry keeps the secrets
    /// it resolves.
    /// </summary>
    void CaptureConfigurationValues();
}

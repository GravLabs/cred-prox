using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;

namespace CredProx;

/// <summary>
/// The completeness hold (lead ruling 2026-11-27 18:03Z): CredProx detects an incomplete
/// configuration itself and holds its last good state until it is complete again. While a
/// watched configuration file failed to load, the root reload token still fires whenever any
/// OTHER provider reloads, and a rebind against that partial configuration would replace the
/// registries built from the broken file and resolve its secrets to null - with no error
/// logged. So: walking the configuration root's providers, each <see cref="FileConfigurationProvider"/>
/// gets an observer chained onto its source's <see cref="FileConfigurationSource.OnLoadException"/>
/// (the host's own handler is kept and called; the observer never sets Ignore). A load failure
/// marks that provider incomplete, records the provider's OWN reload token, and logs one Error.
/// While anything is incomplete, <see cref="ShouldHold"/> says hold: registry rebinds are
/// skipped (announced once at Warning per episode, not per token) and the secret snapshot does
/// not advance. A provider is complete again only when its own token has changed since the
/// failure - its reload callback runs only after a successful load - checked lazily, so nothing
/// depends on change-callback order (it is reverse registration order). When the last incomplete
/// provider recovers: one Information line, and rebinds and recapture resume normally. Chained
/// roots are walked too; non-root configurations cannot show a file load failure, so the hold
/// is inactive there and says so once. Non-file providers are out of scope: their failure modes
/// keep their data (the Key Vault provider keeps polling values on a failed poll).
/// </summary>
internal sealed class ConfigurationCompleteness
{
    private readonly object _gate = new();
    private readonly IConfiguration _configuration;
    private readonly ILogger _logger;

    // File sources the observer is already chained onto: attach once, so repeated walks of a
    // growing root (a ConfigurationManager gains providers after registration) never double-chain.
    private readonly HashSet<FileConfigurationSource> _observed = new();

    // Providers whose last load failed, each with the file it watches and the provider's OWN
    // reload token as it stood at the failure; the token changes exactly on a later success.
    private readonly Dictionary<FileConfigurationProvider, (string Path, IChangeToken Token)> _incomplete = new();

    private bool _armed;
    private bool _armedRoot;
    private bool _holdAnnounced;

    internal ConfigurationCompleteness(IConfiguration configuration, ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        ArgumentNullException.ThrowIfNull(logger);

        _configuration = configuration;
        _logger = logger;
    }

    /// <summary>
    /// True while any watched file provider is incomplete: rebinds must be skipped and the
    /// secret snapshot must not advance. Arms the walk lazily on first call - registries are
    /// built after the host is built, so the providers to observe exist by then - and checks
    /// recovery here as well as on each root change, because the caller may well be the first
    /// callback on the root token that carries the recovery.
    /// </summary>
    internal bool ShouldHold()
    {
        lock (_gate)
        {
            if (!_armed)
            {
                ArmLocked();
            }

            if (!_armedRoot)
            {
                return false;
            }

            EvaluateRecoveriesLocked();
            if (_incomplete.Count == 0)
            {
                return false;
            }

            if (!_holdAnnounced)
            {
                _holdAnnounced = true;
                _logger.LogWarning(
                    "Configuration is incomplete: CredProx holds registry rebinds and freezes the secret snapshot; the previous registries and secrets keep serving until every configuration file loads cleanly again.");
            }

            return true;
        }
    }

    private void ArmLocked()
    {
        _armed = true;

        if (_configuration is not IConfigurationRoot root)
        {
            // A non-root configuration cannot surface a file provider's load failure to this
            // walk; vacuously complete, and the operator is told the hold is not watching (18:03Z
            // addition 1) rather than left to assume it is.
            _armedRoot = false;
            _logger.LogInformation(
                "CredProx completeness hold is inactive: the configuration is not a configuration root, so file load failures cannot be observed; registries and secrets follow it as they are read.");
            return;
        }

        _armedRoot = true;
        WalkLocked(root);

        // Re-walk at each root change: a host can add a file after registration (a
        // ConfigurationManager gains sources at will), and recovery is evaluated here too so a
        // episode with no further rebind trigger still resolves. ChangeToken.OnChange re-arms;
        // the registration lives as long as this singleton.
        _ = ChangeToken.OnChange(root.GetReloadToken, () =>
        {
            lock (_gate)
            {
                EvaluateRecoveriesLocked();
                if (_configuration is IConfigurationRoot current)
                {
                    WalkLocked(current);
                }
            }
        });
    }

    private void WalkLocked(IConfigurationRoot root)
    {
        foreach (var provider in root.Providers)
        {
            switch (provider)
            {
                case FileConfigurationProvider file:
                    ObserveLocked(file);
                    break;
                case ChainedConfigurationProvider chained when chained.Configuration is IConfigurationRoot inner:
                    // Hosts that merge a prebuilt root (AddConfiguration) hide their file
                    // providers one level down (18:03Z addition 2).
                    WalkLocked(inner);
                    break;
            }
        }
    }

    private void ObserveLocked(FileConfigurationProvider provider)
    {
        var source = provider.Source;
        if (!_observed.Add(source))
        {
            return;
        }

        var hostHandler = source.OnLoadException;
        source.OnLoadException = context =>
        {
            // The host's handler keeps running, before anything of ours (18:03Z).
            hostHandler?.Invoke(context);
            if (context.Ignore)
            {
                // The host chose to tolerate this failure; their call, their outcome.
                return;
            }

            lock (_gate)
            {
                if (_incomplete.ContainsKey(provider))
                {
                    // Same provider, still broken: the watcher re-arms and re-fails on every
                    // retry; one Error per failure episode, not one per watcher tick.
                    return;
                }

                _incomplete[provider] = (source.Path ?? string.Empty, provider.GetReloadToken());
                _logger.LogError(
                    "Configuration file '{File}' failed to load with {ErrorType}: CredProx is holding registry rebinds and the secret snapshot; the previous registries and secrets are kept until it loads cleanly again.",
                    source.Path,
                    context.Exception.GetType().Name);
            }
        };
    }

    private void EvaluateRecoveriesLocked()
    {
        if (_incomplete.Count == 0)
        {
            return;
        }

        List<FileConfigurationProvider>? recovered = null;
        foreach (var (provider, entry) in _incomplete)
        {
            if (entry.Token.HasChanged)
            {
                (recovered ??= []).Add(provider);
            }
        }

        if (recovered is null)
        {
            return;
        }

        foreach (var provider in recovered)
        {
            _incomplete.Remove(provider);
        }

        if (_incomplete.Count == 0 && _holdAnnounced)
        {
            // The episode ends in exactly one line, matching the one Warning that opened it;
            // the caller's rebind or recapture that follows is the normal path again.
            _holdAnnounced = false;
            _logger.LogInformation(
                "CredProx configuration loaded cleanly again: resuming registry rebinds and secret snapshot updates.");
        }
    }
}

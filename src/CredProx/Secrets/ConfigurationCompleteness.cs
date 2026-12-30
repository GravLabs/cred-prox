using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;

namespace CredProx;

/// <summary>
/// The completeness hold: CredProx detects an incomplete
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
    // Keyed to the wrapper installed, so a re-walk can tell when the host replaced the
    // handler after arming and chain onto the new one.
    private readonly Dictionary<FileConfigurationSource, Action<FileLoadExceptionContext>> _wrappers = new();

    // Required file providers whose file is missing, each named once per episode.
    // Value: the provider's reload token when its file was first seen back on disk while the
    // provider still held nothing (null until then). See AnyRequiredFileMissingLocked.
    private readonly Dictionary<FileConfigurationProvider, IChangeToken?> _missing = new();

    // Every file provider currently in the root, with its reload-token registration.
    private readonly Dictionary<FileConfigurationProvider, IDisposable> _providers = new();

    // Providers whose last load failed, each with the file it watches and the provider's OWN
    // reload token as it stood at the failure; the token changes exactly on a later success.
    private readonly Dictionary<FileConfigurationProvider, Failure> _incomplete = new();

    // Providers that held data after their last completed load, each with the provider's OWN
    // reload token from that moment. A failed reload empties the data WITHOUT changing that
    // token, and it does so before OnLoadException runs; data gone under an unchanged token
    // is therefore a failure the observer has not recorded yet, and must hold too.
    // The key is one the provider held at that moment: presence is then a single lookup.
    private readonly Dictionary<FileConfigurationProvider, (IChangeToken Token, string Key)> _loaded = new();

    // Counts recorded load failures. A bind that straddles one (the failure lands while the
    // bind reads, and may even recover before the bind ends) sees the count move and is
    // discarded; see BeginBind / BindStillValid.
    private long _failures;

    private bool _armed;
    private bool _armedRoot;
    private bool _holdAnnounced;

    // The root reload token current when the last evaluation said hold; null when that
    // answer must not be reused (see ShouldHold).
    private IChangeToken? _heldUnder;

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

            // While held, a secret read recaptures (and so asks) on every request. Reuse the
            // held answer until something that can release it happens: the root reloads (its
            // token changes; recovery, a re-walk-worthy source edit and a returning file all
            // reload), a provider completes a load, or a failure is recorded. Only a HELD answer
            // is reused: a "complete" answer is re-evaluated each time, because a failure in
            // flight raises no event at all.
            if (_heldUnder is { HasChanged: false })
            {
                return true;
            }

            var token = ((IConfigurationRoot)_configuration).GetReloadToken();
            var holding = EvaluateLocked();
            // Not while a required file is missing: its return raises no event the cache would
            // see if the watcher misses it, and each check is what notices it is back.
            _heldUnder = holding && _missing.Count == 0 ? token : null;
            return holding;
        }
    }

    // The one place the hold is decided and announced. Three signals, any one holds:
    // - a recorded load failure whose provider has not reloaded since;
    // - a failure in flight: the provider clears its data before it raises OnLoadException,
    //   so data gone under an unchanged provider token holds before the observer records it;
    // - a required file deleted at runtime: .NET reloads a missing file as empty (it applies
    //   optional:false only to the first load) and raises no error.
    // Whatever the signal, an episode opens with one Warning and closes with one Information.
    private bool EvaluateLocked()
    {
        RewalkLocked();
        EvaluateRecoveriesLocked();

        // Every signal is evaluated (no short-circuit) so each missing file is named once.
        var missing = AnyRequiredFileMissingLocked();
        var holding = _incomplete.Count > 0 | AnyClearedWithoutReloadLocked() | missing;
        if (holding && !_holdAnnounced)
        {
            _holdAnnounced = true;
            _logger.LogWarning(
                "Configuration is incomplete: CredProx holds registry rebinds and freezes the secret snapshot; the previous registries and secrets keep serving until every configuration file loads cleanly again.");
        }
        else if (!holding && _holdAnnounced)
        {
            // The episode ends in exactly one line, matching the one Warning that opened it;
            // the caller's rebind or recapture that follows is the normal path again.
            _holdAnnounced = false;
            _logger.LogInformation(
                "CredProx configuration loaded cleanly again: resuming registry rebinds and secret snapshot updates.");
        }

        return holding;
    }

    /// <summary>
    /// Opens a bind (a registry rebind or a secret capture): false while the hold is up.
    /// Otherwise <paramref name="stamp"/> marks the start, for <see cref="BindStillValid"/>.
    /// </summary>
    /// <remarks>
    /// Checking once before the bind is not enough: another file's failing reload can empty
    /// its data WHILE the bind reads, and the result would be partial with no later trigger to
    /// replace it until recovery. So every bind checks, reads, then checks again.
    /// </remarks>
    internal bool BeginBind(out long stamp)
    {
        lock (_gate)
        {
            stamp = _failures;
        }

        return !ShouldHold();
    }

    /// <summary>
    /// True when the bind opened with <paramref name="stamp"/> read complete configuration:
    /// no hold now, and no load failure recorded since it opened. False means discard the
    /// result and keep the previous state; recovery's reload brings the next bind.
    /// </summary>
    internal bool BindStillValid(long stamp)
    {
        if (ShouldHold())
        {
            return false;
        }

        lock (_gate)
        {
            return _failures == stamp;
        }
    }

    private void ArmLocked()
    {
        _armed = true;

        if (_configuration is not IConfigurationRoot root)
        {
            // A non-root configuration cannot surface a file provider's load failure to this
            // walk; vacuously complete, and the operator is told the hold is not watching (
            // addition 1) rather than left to assume it is.
            _armedRoot = false;
            _logger.LogInformation(
                "CredProx completeness hold is inactive: the configuration is not a configuration root, so file load failures cannot be observed; registries and secrets follow it as they are read.");
            return;
        }

        _armedRoot = true;
        RewalkLocked();

        // Re-walk at each root change: a host can add a file after registration (a
        // ConfigurationManager gains sources at will), and recovery is evaluated here too so a
        // episode with no further rebind trigger still resolves. ChangeToken.OnChange re-arms
        // the registration lives as long as this singleton.
        _ = ChangeToken.OnChange(root.GetReloadToken, () =>
        {
            lock (_gate)
            {
                _ = EvaluateLocked();
            }
        });
    }

    // Brings the observed set in line with the root's providers as they are NOW. A
    // ConfigurationManager whose source list is edited (remove, insert, clear) disposes every
    // provider and builds new ones: state keyed to a provider no longer in the root is dropped,
    // or a failure recorded against a disposed provider - whose token never changes again -
    // would hold forever. Cheap (a walk of the provider list), so every evaluation runs it.
    private void RewalkLocked()
    {
        if (_configuration is not IConfigurationRoot root)
        {
            return;
        }

        var live = new HashSet<FileConfigurationProvider>();
        WalkLocked(root, live);

        List<FileConfigurationProvider>? gone = null;
        foreach (var provider in _providers.Keys)
        {
            if (!live.Contains(provider))
            {
                (gone ??= []).Add(provider);
            }
        }

        // A failure can also be recorded against a provider that is not in the root (yet): a
        // ConfigurationManager rebuild loads its new providers before swapping them in. One
        // that threw aborted the swap and never joins: drop it, or it holds forever. One the
        // host IGNORED did not abort anything - the swap brings it in, empty, and raises a
        // root change - so it is kept until a root change has come and gone with it still
        // absent.
        foreach (var (provider, failure) in _incomplete)
        {
            if (live.Contains(provider))
            {
                failure.AbsentSince = null;
            }
            else if (!failure.Ignored)
            {
                (gone ??= []).Add(provider);
            }
            else if (failure.AbsentSince is null)
            {
                failure.AbsentSince = root.GetReloadToken();
            }
            else if (failure.AbsentSince.HasChanged)
            {
                (gone ??= []).Add(provider);
            }
        }

        if (gone is null)
        {
            return;
        }

        foreach (var provider in gone)
        {
            if (_providers.Remove(provider, out var registration))
            {
                registration.Dispose();
            }

            _incomplete.Remove(provider);
            _loaded.Remove(provider);
            _missing.Remove(provider);
        }
    }

    private void WalkLocked(IConfigurationRoot root, HashSet<FileConfigurationProvider> live)
    {
        foreach (var provider in root.Providers)
        {
            switch (provider)
            {
                case FileConfigurationProvider file:
                    live.Add(file);
                    ObserveLocked(file);
                    break;
                case ChainedConfigurationProvider chained when chained.Configuration is IConfigurationRoot inner:
                    // Hosts that merge a prebuilt root (AddConfiguration) hide their file
                    // providers one level down.
                    WalkLocked(inner, live);
                    break;
            }
        }
    }

    // Kept whole: runs under the completeness lock, and the record, token chain and failure hook must be registered as one ordered step.
    private void ObserveLocked(FileConfigurationProvider provider)
    {
        if (!_providers.ContainsKey(provider))
        {
            // A completed load (clean, or a failure the host chose to ignore) fires the
            // provider's own token after its data is in place; record what it holds under the
            // new token. Disposed when the provider leaves the root.
            RecordLoadedLocked(provider);
            if (_incomplete.TryGetValue(provider, out var early) && early.AwaitingReload && early.Token.HasChanged)
            {
                // An ignored failure whose own completing reload ran before this provider was
                // observed: from here, the next reload is the successful one.
                early.Rearm(provider.GetReloadToken());
            }

            _providers[provider] = ChangeToken.OnChange(provider.GetReloadToken, () =>
            {
                lock (_gate)
                {
                    if (_providers.ContainsKey(provider))
                    {
                        OnProviderReloadedLocked(provider);
                    }
                }
            });
        }

        var source = provider.Source;
        if (_wrappers.TryGetValue(source, out var installed) && ReferenceEquals(source.OnLoadException, installed))
        {
            return;
        }

        // Chained onto the SOURCE, which outlives its providers: a ConfigurationManager
        // rebuild makes a new provider over the same source, so the failure is recorded
        // against the provider that raised it (context.Provider), never one captured here.
        // A host that replaced the handler after arming is chained onto again here, at the
        // next re-walk: every root change, and every hold check except one answered from the
        // cached held result (ShouldHold), which only exists while a hold is already up. A
        // failure before that re-walk is still held by the empty-data signal; only its Error
        // line, which the observer writes, is missing.
        var hostHandler = source.OnLoadException;
        Action<FileLoadExceptionContext> wrapper = context =>
        {
            // The host's handler keeps running, before anything of ours.
            hostHandler?.Invoke(context);
            if (context.Provider is not FileConfigurationProvider failed)
            {
                return;
            }

            // Ignore = true only stops the exception: the provider still cleared the file's
            // data and now completes the reload over it. That is a failure all the same, so it
            // holds; the reload it lets through is not a recovery (AwaitingReload), only the
            // next one is.
            lock (_gate)
            {
                if (_incomplete.TryGetValue(failed, out var known))
                {
                    // Same provider, still broken: the watcher re-arms and re-fails on every
                    // retry; one Error per failure episode, not one per watcher tick.
                    if (context.Ignore)
                    {
                        known.AwaitingReload = true;
                        known.Ignored = true;
                    }

                    return;
                }

                _incomplete[failed] = new Failure(failed.GetReloadToken(), context.Ignore);
                _failures++;
                _heldUnder = null;
                _logger.LogError(
                    "Configuration file '{File}' failed to load with {ErrorType}: CredProx is holding registry rebinds and the secret snapshot; the previous registries and secrets are kept until it loads cleanly again.",
                    source.Path,
                    context.Exception.GetType().Name);
            }
        };
        source.OnLoadException = wrapper;
        _wrappers[source] = wrapper;
    }

    private void OnProviderReloadedLocked(FileConfigurationProvider provider)
    {
        if (_incomplete.TryGetValue(provider, out var failure) && failure.AwaitingReload)
        {
            // The reload an ignored failure let through, over cleared data: recovery is the
            // NEXT reload of this provider.
            failure.Rearm(provider.GetReloadToken());
        }

        _heldUnder = null;
        RecordLoadedLocked(provider);
    }

    // A recorded load failure: the provider's own reload token as it stood when the failure
    // counted, which changes exactly on the next completed load. AwaitingReload marks a
    // failure the host ignored, whose own completing reload is still to come and must not
    // read as a recovery.
    private sealed class Failure(IChangeToken token, bool awaitingReload)
    {
        public IChangeToken Token { get; private set; } = token;

        public bool AwaitingReload { get; set; } = awaitingReload;

        // An ignored failure does not abort a ConfigurationManager rebuild: its provider is
        // about to be swapped in, empty. See RewalkLocked.
        public bool Ignored { get; set; } = awaitingReload;

        // The root's reload token when this failure's provider was first seen outside the
        // root; null while it is live.
        public IChangeToken? AbsentSince { get; set; }

        public bool Recovered => !AwaitingReload && Token.HasChanged;

        public void Rearm(IChangeToken token)
        {
            Token = token;
            AwaitingReload = false;
        }
    }

    private void RecordLoadedLocked(FileConfigurationProvider provider)
    {
        // Read the token first: a reload landing between the two leaves it already fired, and
        // a fired token never signals (the safe direction is a missed in-flight signal that
        // the observer still records, never a false hold).
        var token = provider.GetReloadToken();
        if (FindAnyKey(provider) is { } key)
        {
            _loaded[provider] = (token, key);
        }
        else
        {
            _loaded.Remove(provider);
        }
    }

    private bool AnyClearedWithoutReloadLocked()
    {
        foreach (var (provider, (token, key)) in _loaded)
        {
            if (!token.HasChanged && !HasKey(provider, key))
            {
                return true;
            }
        }

        return false;
    }

    // A required file's episode lasts until the PROVIDER has its data back, not merely until
    // the file is back on disk: a reload while the file was missing left the provider empty,
    // and a recopy can land in the watcher's gap and never be reloaded. Released when the
    // provider holds data again (in _loaded) or has completed a load since the file was seen
    // back (which covers a file that legitimately came back empty).
    private bool AnyRequiredFileMissingLocked()
    {
        var any = false;
        foreach (var provider in _providers.Keys)
        {
            if (IsRequiredFileMissing(provider))
            {
                any = true;
                if (_missing.TryAdd(provider, null))
                {
                    _logger.LogError(
                        "Configuration file '{File}' is required but missing: CredProx is holding registry rebinds and the secret snapshot; the previous registries and secrets are kept until it is back.",
                        provider.Source.Path);
                }
                else
                {
                    _missing[provider] = null;
                }

                continue;
            }

            if (!_missing.TryGetValue(provider, out var backToken))
            {
                continue;
            }

            if (_loaded.ContainsKey(provider) || backToken is { HasChanged: true })
            {
                _missing.Remove(provider);
                continue;
            }

            any = true;
            if (backToken is null)
            {
                // Back on disk, still empty in memory. The watcher may never deliver this
                // change (the recopy fell in its gap), so reload the provider once ourselves:
                // Load is the provider's own public reload (ConfigurationRoot.Reload calls
                // exactly this), it runs off this lock, and if the file is bad the observer
                // records the failure and the hold continues. The alternative - an Error asking
                // for a restart - would keep a running proxy stale until someone acts.
                _missing[provider] = provider.GetReloadToken();
                _logger.LogInformation(
                    "Configuration file '{File}' is back but not yet reloaded: CredProx reloads it once and keeps holding until it has.",
                    provider.Source.Path);
                ThreadPool.QueueUserWorkItem(static state =>
                {
                    try
                    {
                        state.Load();
                    }
                    catch (Exception ex) when (IsNonFatal(ex))
                    {
                        // A failed load is recorded by the observer and keeps the hold.
                    }
                }, provider, preferLocal: false);
            }
        }

        return any;
    }

    private static bool IsRequiredFileMissing(FileConfigurationProvider provider)
    {
        // Only a reloading source can lose its data to a deletion: a provider that never
        // reloads keeps what it loaded at startup, so its file missing from disk (a deploy
        // recopying it, say) leaves the configuration complete and must not hold.
        var source = provider.Source;
        if (source.Optional || !source.ReloadOnChange || source.FileProvider is not { } files)
        {
            return false;
        }

        try
        {
            return !files.GetFileInfo(source.Path ?? string.Empty).Exists;
        }
        catch (Exception ex) when (IsNonFatal(ex))
        {
            // The host's file provider failed to answer: no evidence the file is gone, and
            // nothing may throw into a bind. Not missing.
            return false;
        }
    }

    // Presence of one remembered key: a single dictionary lookup, where enumerating the
    // provider's keys would build and sort all of them on every hold check. A failed load
    // replaces the data with an empty dictionary, so the key goes with it.
    // The provider's data has no lock: a runtime write through the root (root[key] = value)
    // mutates that dictionary in place, and a concurrent read can throw. A failed load
    // REPLACES the dictionary rather than mutating it, so a collection under modification is
    // one that holds data: say so, never throw into a bind.
    private static bool HasKey(FileConfigurationProvider provider, string key)
    {
        try
        {
            return provider.TryGet(key, out _);
        }
        catch (Exception ex) when (IsNonFatal(ex))
        {
            return true;
        }
    }

    // A provider's read paths are host code (custom providers included): whatever they throw,
    // short of the process-fatal, reads as data present - no hold is ever invented from a
    // misbehaving read, and nothing escapes into a rebind or a secret read.
    private static bool IsNonFatal(Exception ex) =>
        ex is not (OutOfMemoryException or InsufficientExecutionStackException or AccessViolationException);

    // A key the provider holds, found by descending its first child at each level; null when
    // it holds none. Runs once per completed load, not per hold check.
    private static string? FindAnyKey(FileConfigurationProvider provider)
    {
        try
        {
            string? path = null;
            while (provider.GetChildKeys([], path).FirstOrDefault() is { } child)
            {
                path = path is null ? child : ConfigurationPath.Combine(path, child);
                if (provider.TryGet(path, out _))
                {
                    return path;
                }
            }

            return null;
        }
        catch (Exception ex) when (IsNonFatal(ex))
        {
            // Mid-write or a failing read: record nothing; the in-flight signal is off for this provider until
            // its next completed load, and the observer still records any failure.
            return null;
        }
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
            if (entry.Recovered)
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
    }
}

using System.Runtime.CompilerServices;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using Yarp.ReverseProxy.Configuration;

namespace CredProx;

/// <summary>
/// Unit three (lead ruling 2026-11-27 19:03Z, shape confirmed 19:11Z): the completeness hold
/// extended to the YARP route table. While <see cref="ConfigurationCompleteness"/> reports an
/// incomplete configuration, the root reload token still fires whenever another provider
/// reloads - and YARP's own provider would then rebuild its route table from the file data the
/// failed load cleared, dropping every route the broken file carried. Requests die at endpoint
/// routing before any authentication, with no audit line and nothing logged (the d6 third-lever
/// finding: 8020/14229 caller failures with the library itself healthy and silent;
/// slice 4b evaluation record, drill d6 third lever).
/// This decorator, registered by <c>AddCredProx(IReverseProxyBuilder)</c> around every provider
/// present at that point, makes YARP read the provider through the hold:
/// <list type="bullet">
/// <item><see cref="GetConfig"/> serves the last configuration seen while the configuration was
/// complete; an initial load is never held (with no complete snapshot there is nothing to hold,
/// and startup must never fail because of this class);</item>
/// <item>the change token handed to YARP does not fire for changes made while incomplete; after
/// recovery it fires exactly once - and only once the inner provider has produced a
/// configuration it was not seen producing while held, so YARP is never handed a gutted
/// snapshot; route edits made in the fix land with that fire;</item>
/// <item>while the hold is inactive - no file source, all files healthy - every call is plain
/// pass-through: behavior is what it is today.</item>
/// </list>
/// The derived token replaces the one on the served <see cref="IProxyConfig.ChangeToken"/> -
/// the only token surface YARP 2.3.0 watches. Detecting recovery through <see cref="ConfigurationCompleteness.ShouldHold"/>
/// is order-independent (that was always true); protecting the content and releasing are keyed
/// on <em>object identity</em>, which is what makes them order-independent too: every inner
/// configuration seen while held is remembered (weakly) and neither served nor released to -
/// even after the hold clears - until the inner provider hands out a configuration that was
/// never part of the episode. Release is therefore a single path (the inner rebuild), not
/// whichever change callback dispatches first: watching the root token for release let the
/// wrapper fire while the inner provider still held the gutted snapshot, and YARP's pull then
/// passed that snapshot through - measured as 17 routing-layer 404s in 16 of 30 release
/// episodes (slice 4b, fold ruling 2026-11-27 23:46Z).
/// Two Information lines per hold episode (lead ruling 19:28Z), own category: one at hold
/// inception naming the held route count, one at release. Neither comes from <see
/// cref="GetConfig"/> - while the hold is up YARP's watched token never fires and nothing
/// pulls, so a pull-path announcement is invisible in production (drill d6 re-run witness
/// element; cell (g)); the existing hold Warning keeps its own words; a provider registered after
/// <c>AddCredProx</c> cannot be wrapped here - the startup validator names it as unprotected.
/// </summary>
internal sealed class CompletenessHeldProxyConfigProvider : IProxyConfigProvider
{
    private readonly IProxyConfigProvider _inner;
    private readonly ConfigurationCompleteness? _completeness;
    private readonly ILogger _logger;
    private readonly object _gate = new();

    // The last configuration observed while the configuration was complete - what YARP keeps
    // serving while the hold is up. Null until the first complete read (the startup guard).
    private IProxyConfig? _lastComplete;

    // The token generation currently handed out; cancelled exactly once per episode or change.
    private CancellationTokenSource? _current;

    // Every inner configuration object observed while the hold was up. A gutted rebuild keeps
    // its identity after recovery (the inner provider keeps handing out the same object until
    // it rebuilds), so neither serving nor release can be fooled by a gutted snapshot that
    // outlives the hold - no dependence on which change callback dispatches first. Weak table:
    // entries die with the configurations they name; the episode set is a handful of objects.
    private readonly ConditionalWeakTable<IProxyConfig, object> _seenWhileHeld = new();
    private bool _announced;

    internal CompletenessHeldProxyConfigProvider(
        IProxyConfigProvider inner,
        ConfigurationCompleteness? completeness,
        IConfiguration configuration,
        ILogger logger)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _completeness = completeness;
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));

        // YARP 2.3.0 carries the change token on the configuration (IProxyConfig.ChangeToken);
        // ChangeToken.OnChange re-arms, so this tracks every rebuild of the inner provider -
        // including the one guaranteed after recovery, which is the sole release evidence. The
        // root token is deliberately NOT watched: it carries no information about which inner
        // configuration exists at dispatch time, and firing release from it is the measured
        // defect (class summary). The parameter stays for the registration shape.
        _ = configuration;
        _ = ChangeToken.OnChange(() => _inner.GetConfig().ChangeToken, OnInnerChange);
    }

    /// <inheritdoc />
    public IProxyConfig GetConfig()
    {
        var config = _inner.GetConfig();
        lock (_gate)
        {
            var holding = _completeness is not null && _completeness.ShouldHold();
            if (!holding && !_seenWhileHeld.TryGetValue(config, out _))
            {
                _lastComplete = config;
                return new HeldConfig(config, CurrentTokenLocked());
            }

            // Either the hold is up, or this exact object was produced while it was - YARP must
            // not see it even though the hold has since cleared (fold ruling 23:46Z). Record
            // the identity while held so the check outlives the episode.
            if (holding)
            {
                _seenWhileHeld.TryAdd(config, new object());
            }

            // No announcement here: while held we never fire YARP's watched token, so nothing
            // pulls this method mid-episode and a pull-path announcement is production-invisible
            // (d6 re-run witness element FAIL; cell (g) RED). The announcement lives at hold
            // inception in OnInnerChange; the matching release line logs at FireCurrentLocked.
            // Startup guard (ruling 19:04Z): with no complete snapshot yet the hold cannot hold
            // - pass the initial configuration through, whatever it is.
            return new HeldConfig(_lastComplete ?? config, CurrentTokenLocked());
        }
    }

    private IChangeToken CurrentTokenLocked()
    {
        _current ??= new CancellationTokenSource();
        return new CancellationChangeToken(_current.Token);
    }

    private void OnInnerChange()
    {
        lock (_gate)
        {
            var config = _inner.GetConfig();
            if (_completeness is not null && _completeness.ShouldHold())
            {
                // This rebuild came from gutted file data; remember its identity so it can
                // never be served or released to, even after the hold clears.
                _seenWhileHeld.TryAdd(config, new object());
                if (_lastComplete is not null && !_announced)
                {
                    // Hold inception, exactly once per episode (lead ruling 19:28Z): YARP is
                    // NOT told about this change, so no pull follows - this is the one point
                    // on the production path where a held route table can be announced. The
                    // startup guard suppresses it until a complete snapshot exists: with
                    // _lastComplete null nothing is actually being held.
                    _announced = true;
                    _logger.LogInformation(
                        "CredProx holds the YARP route table: the configuration is incomplete; the last complete proxy configuration ({RouteCount} routes) keeps serving until every configuration file loads cleanly again.",
                        _lastComplete.Routes.Count);
                }

                return;
            }

            // Not holding. If the current rebuild is one we saw while the hold was up, the
            // inner provider has not rebuilt since recovery - firing now would hand YARP the
            // gutted snapshot, the measured release-404 defect. ChangeToken.OnChange re-arms,
            // so the post-recovery rebuild always arrives; release waits for it.
            if (_seenWhileHeld.TryGetValue(config, out _))
            {
                return;
            }

            FireCurrentLocked();
        }
    }

    private void FireCurrentLocked()
    {
        if (_announced)
        {
            // One release line per episode (lead ruling 19:28Z), logged at the single release
            // choke point - OnInnerChange with a configuration never seen while held. There is
            // no second path anymore, so the line cannot be order-skipped.
            _announced = false; // a future episode announces again, once
            _logger.LogInformation(
                "CredProx released the YARP route table: the configuration loaded cleanly again; the current configuration now serves and route edits land normally.");
        }

        var current = _current;
        _current = null; // the next request gets a fresh generation before this one fires
        current?.Cancel();
    }

    /// <summary>The wrapped view: the held (or current) content, the derived token.</summary>
    private sealed class HeldConfig(IProxyConfig inner, IChangeToken token) : IProxyConfig
    {
        public IReadOnlyList<RouteConfig> Routes => inner.Routes;
        public IReadOnlyList<ClusterConfig> Clusters => inner.Clusters;
        public string RevisionId => inner.RevisionId;
        public IChangeToken ChangeToken => token;
    }
}

/// <summary>
/// The carrier that lets DI construct a wrapped provider's original - including YARP's own
/// internal <c>ConfigurationConfigProvider</c> - without reflection: the original descriptor is
/// re-registered under its own implementation type (which MS DI builds, internal or not) and
/// handed here. Registration order of the holders matches the originals, so the wrapper pairing
/// in CredProxReverseProxyBuilderExtensions.WrapProxyConfigProviders is by position.
/// </summary>
internal sealed class ProxyConfigOriginalHolder(IProxyConfigProvider inner)
{
    public IProxyConfigProvider Inner { get; } = inner ?? throw new ArgumentNullException(nameof(inner));
}

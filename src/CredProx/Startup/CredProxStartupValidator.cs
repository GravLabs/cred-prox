using System.Diagnostics.CodeAnalysis;
using System.Text;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Yarp.ReverseProxy.Configuration;

namespace CredProx;

/// <summary>
/// The CredProx startup gate, run as the host starts:
/// <list type="bullet">
/// <item>resolves the credential, destination and connection registries — every section
/// binds and every client certificate loads before traffic (no lazy first-request
/// surprises);</item>
/// <item>resolves every literal <c>secret:</c> reference — including ones a referenced
/// preset introduces — and rejects nested-brace secret declarations (declared reference shapes only);</item>
/// <item>warns on fully-dynamic secret declarations whose shape admits every name;</item>
/// <item>checks every YARP <c>CredProx.Credential</c> / <c>CredProx.Destination</c> /
/// <c>CredProx.Connection</c> metadata reference and every credential's
/// <c>Connection</c> option against the registries;</item>
/// <item>when caller authentication is registered, binds <c>CredProx:Callers</c> and
/// checks every caller operation <c>Route</c> reference against the configured routes;</item>
/// <item>binds <c>CredProx:KillSwitch</c>, so a switch that cannot be read is
/// a startup failure and never an unarmed switch;</item>
/// <item>once the gate passes, logs one Information line naming the live caller
/// admission mechanisms — names and types only, never configuration values — so a
/// mechanism missing from the configuration is visible at startup (an empty section
/// and an absent one bind the same);</item>
/// <item>refuses <c>CredProx:Throttling</c> / <c>CredProx:Resilience</c> /
/// <c>CredProx:Health</c> / <c>CredProx:Metering</c> configuration whose feature is not
/// registered — those sections ship in the CredProx.Operations add-on (ADR-0005), and a
/// configured limit must never sit inert.</item>
/// </list>
/// All problems are collected into one <see cref="OptionsValidationException"/> naming
/// references — never values.
/// </summary>
/// <remarks>
/// This is the startup gate; after startup, <see cref="CredProxConfigValidator"/> re-runs
/// the metadata cross-checks on every YARP configuration load, so a bad reload is refused
/// and the previous configuration keeps serving.
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class CredProxStartupValidator : IHostedService
{
    private readonly IServiceProvider _services;
    private readonly IReadOnlyList<IProxyConfigProvider> _proxyConfigProviders;
    private readonly IConfiguration _configuration;
    private readonly SecretReferenceValidator _secretValidator;
    private readonly IReadOnlyList<IPresetSource> _presetSources;
    private readonly ILogger<CredProxStartupValidator> _logger;

    /// <summary>Creates the validator.</summary>
    /// <param name="services">Resolves the registries eagerly.</param>
    /// <param name="proxyConfigProviders">The YARP config sources whose metadata is checked.</param>
    /// <param name="configuration">The application configuration root.</param>
    /// <param name="secretValidator">The literal-reference resolver.</param>
    /// <param name="presetSources">The preset sources, so preset-introduced secret references are scanned too.</param>
    /// <param name="logger">Logs fully-dynamic declaration warnings.</param>
    internal CredProxStartupValidator(
        IServiceProvider services,
        IEnumerable<IProxyConfigProvider> proxyConfigProviders,
        IConfiguration configuration,
        SecretReferenceValidator secretValidator,
        IEnumerable<IPresetSource> presetSources,
        ILogger<CredProxStartupValidator> logger)
    {
        _services = services ?? throw new ArgumentNullException(nameof(services));
        _proxyConfigProviders = (proxyConfigProviders ?? throw new ArgumentNullException(nameof(proxyConfigProviders))).ToList();
        _configuration = configuration ?? throw new ArgumentNullException(nameof(configuration));
        _secretValidator = secretValidator ?? throw new ArgumentNullException(nameof(secretValidator));
        _presetSources = (presetSources ?? throw new ArgumentNullException(nameof(presetSources))).ToList();
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
    }

    /// <inheritdoc />
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var errors = new List<string>();

        // Eager binds: the constructors throw OptionsValidationException with their own
        // collected errors; resolve them all so one startup reports everything fixable.
        CredentialRegistry? credentials = null;
        DestinationRegistry? destinations = null;
        ConnectionRegistry? connections = null;

        try
        {
            credentials = _services.GetRequiredService<CredentialRegistry>();
        }
        catch (OptionsValidationException ex)
        {
            errors.AddRange(ex.Failures);
        }

        try
        {
            destinations = _services.GetService<DestinationRegistry>();
        }
        catch (OptionsValidationException ex)
        {
            errors.AddRange(ex.Failures);
        }

        try
        {
            connections = _services.GetService<ConnectionRegistry>();
        }
        catch (OptionsValidationException ex)
        {
            errors.AddRange(ex.Failures);
        }

        CallerRegistry? callers = null;
        try
        {
            // Optional: present only when caller authentication is registered. The
            // provider's constructor performs the initial bind, so resolving it here is
            // what makes a bad caller section a startup failure rather than a
            // first-request surprise.
            callers = _services.GetService<CallerRegistry>();
        }
        catch (OptionsValidationException ex)
        {
            errors.AddRange(ex.Failures);
        }

        try
        {
            // The kill switch (M18, §8.4): bound eagerly too — a section that refuses
            // validation must fail startup, not first leave the switch unarmed until the
            // first request the operator meant to block.
            _ = _services.GetService<KillSwitchRegistry>();
        }
        catch (OptionsValidationException ex)
        {
            errors.AddRange(ex.Failures);
        }

        // Scan the preset-composed view: a secret reference a preset introduces must
        // resolve through the host's secret source just like one the host wrote (§5.2
        // "Presets"). Unknown-preset errors are reported by the binder, not duplicated here.
        var credProxSection = PresetConfiguration
            .Compose(_configuration, _presetSources, [])
            .GetSection("CredProx");

        try
        {
            await _secretValidator.ValidateAsync(credProxSection, cancellationToken).ConfigureAwait(false);
        }
        catch (OptionsValidationException ex)
        {
            errors.AddRange(ex.Failures);
        }

        ScanSecretDeclarations(credProxSection, errors);

        ValidateProxyMetadata(errors, credentials, destinations, connections, callers);

        RejectUnregisteredOperationsSections(errors);

        // The core options' own bounds: a negative aggregate body cap would silently
        // mean "disabled", so it is refused like the other option checks.
        var coreOptions = new CredProxCoreOptions();
        credProxSection.Bind(coreOptions);
        if (coreOptions.MaxAggregateBodyBytes < 0)
        {
            errors.Add("CredProx:MaxAggregateBodyBytes must be >= 0 (0 disables the aggregate body bound).");
        }

        if (errors.Count > 0)
        {
            throw new OptionsValidationException("CredProx", typeof(object), errors);
        }

        // The line describes the EFFECTIVE configuration, so it follows the gate: a
        // refused startup has no effective configuration to name.
        WarnUnwrappedProxyConfigProviders();
        LogSecretSourceShape();
        await LogCallerAdmissionMechanismsAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// F-5 (fold): a host that replaces <see cref="Abstractions.ISecretSource"/> with a
    /// source not backed by configuration (a vault, an external store) takes the secret
    /// part out of the completeness hold's reach — the hold watches configuration files,
    /// and a non-configuration source is not one. The marker interface is the truth, not
    /// a type list: any source carrying the hold's own
    /// <see cref="IConfigurationBackedSecretSource"/> is watched; everything else gets
    /// one Information line naming the source type and which hold parts still apply —
    /// the shape of the non-configuration-root line in ConfigurationCompleteness, which
    /// is exactly the precedent for announcing an inactive part instead of leaving the
    /// operator to assume it is watching. In this shape the whole hold is inactive, not
    /// just the secret part: the completeness tracker is constructed only inside the
    /// configuration-backed source, so a replaced source leaves no tracker for the
    /// registry gates or the route-table wrapper to consult — nothing is held over the
    /// configuration files, and the single-watch registries rebind only when the host
    /// source's own token fires (the caller and kill-switch registries additionally follow
    /// configuration reloads — flipping a switch is a configuration edit). The line says
    /// exactly that; it must not promise more. Names only.
    /// </summary>
    private void LogSecretSourceShape()
    {
        var source = _services.GetService<Abstractions.ISecretSource>();
        if (source is IConfigurationBackedSecretSource)
        {
            return;
        }

        _logger.LogInformation(
            "CredProx completeness hold: the secret source {Source} is not backed by configuration, so no completeness tracker exists on this host and the completeness hold is inactive: registry rebinds and route-table rebuilds against the configuration files are not held when a watched file fails to load, and the credential, destination and connection registries rebind only when that source's own change token fires (the caller and kill-switch registries also follow configuration reloads).",
            source?.GetType().FullName ?? "none registered");
    }

    /// <summary>
    /// Unit three (ruling 19:04Z): <c>AddCredProx(IReverseProxyBuilder)</c> wraps every proxy
    /// configuration provider registered at that point in the completeness hold, but a provider
    /// registered after it — or supplied outside the CredProx chain — cannot be wrapped. The
    /// documented shape (README.md:24, <c>LoadFromConfig</c> then <c>AddCredProx</c>) is
    /// covered; this is the honest gap named at startup, not silently unprotected: while the
    /// completeness hold is up, an unwrapped provider still rebuilds its route table from the
    /// cleared file data and its routes drop while the held tables keep serving.
    /// F-4 (fold ruling): keyed registrations the wrapping pass left in place are invisible
    /// to the unkeyed enumerable resolved here — an unresolvable provider is not in it — so
    /// the names recorded at registration time by <see cref="ProxyConfigUnwrappedRegistrations"/>
    /// are merged in. The distinct merge is what keeps one Warning line: a provider named by
    /// either source appears once, never twice.
    /// </summary>
    private void WarnUnwrappedProxyConfigProviders()
    {
        var unwrapped = _proxyConfigProviders
            .Where(p => p.GetType() != typeof(CompletenessHeldProxyConfigProvider))
            .Select(p => p.GetType().FullName ?? p.GetType().Name);
        IEnumerable<string> skipped =
            _services.GetService<ProxyConfigUnwrappedRegistrations>() is { } marker ? marker.Names : [];
        var all = unwrapped
            .Concat(skipped)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        if (all.Count > 0)
        {
            _logger.LogWarning(
                "CredProx completeness hold: proxy configuration provider(s) {Providers} are not wrapped by the completeness hold (registered after AddCredProx, keyed, or outside its chain); their route tables are not protected when a configuration file fails to load.",
                string.Join(", ", all));
        }
    }

    /// <summary>
    /// One Information line at startup naming the caller admission mechanisms that are
    /// live: <c>caller keys</c> when the caller-key machinery is registered (it registers
    /// itself from a configured key hash, so the registration marker — not who called
    /// what — is the truth), <c>caller tokens</c> when the caller-token scheme is present
    /// (scheme presence covers a host-supplied handler under the same scheme name), and
    /// every further registered authenticator by type name. Names and types only, never
    /// configuration values: a configured hash is credential material and an authority or
    /// audience is not a log's business. An empty <c>CredProx:CallerToken</c> section and
    /// an absent one bind the same and register the same, which is exactly why the gate
    /// cannot gate on it — this line is what makes a mechanism an operator forgot, or
    /// never installed, visible on every start. No caller-admission mTLS mechanism exists
    /// in CredProx: client certificates are outbound vendor presentation only (see the
    /// coverage map), so the line names what can be live and stays honest by silence about
    /// what never can be.
    /// </summary>
    private async Task LogCallerAdmissionMechanismsAsync()
    {
        var mechanisms = new List<string>();
        if (_services.GetService<CallerKeyMachineryRegistered>() is not null)
        {
            mechanisms.Add("caller keys");
        }

        if (_services.GetService<IAuthenticationSchemeProvider>() is { } schemes
            && await schemes.GetSchemeAsync(CredProxAuth.CallerTokenScheme).ConfigureAwait(false) is not null)
        {
            mechanisms.Add("caller tokens");
        }

        // The built-in token authenticator lives in CredProx.Identity; the core matches
        // it by full type name, the same doctrine as the guard above and the Operations
        // marker check below — the core must not know the add-on's types.
        mechanisms.AddRange(_services.GetServices<ICallerAuthenticator>()
            .Select(authenticator => authenticator.GetType().FullName!)
            .Where(name => name != typeof(CallerKeyAuthenticator).FullName
                && name != "CredProx.CallerTokenAuthenticator")
            .Distinct(StringComparer.Ordinal)
            .OrderBy(name => name, StringComparer.Ordinal));

        _logger.LogInformation(
            "CredProx caller admission mechanisms live at startup: {Mechanisms}.",
            mechanisms.Count > 0 ? string.Join(", ", mechanisms) : "none");
    }

    /// <summary>
    /// The <c>CredProx:Throttling</c>, <c>CredProx:Resilience</c>, <c>CredProx:Health</c>
    /// and <c>CredProx:Metering</c> sections belong to the CredProx.Operations add-on. A
    /// configured section whose feature is not registered is refused at startup, not left
    /// inert: an operator who wrote a limit, enabled a probe or armed metering expects it
    /// enforced, and silence is the worst outcome. Detection goes through the public
    /// abstractions the add-on registers into
    /// (<see cref="IPipelineFeature"/>, <see cref="ICredentialHealthProbe"/>,
    /// <see cref="IResponseFeature"/>) matched on the built-in implementation names — the
    /// core must not know the add-on's assembly the way the credential binder already does
    /// not know the OAuth providers'.
    /// </summary>
    private void RejectUnregisteredOperationsSections(List<string> errors)
    {
        var featureNames = (_services.GetService<IEnumerable<IPipelineFeature>>() ?? [])
            .Select(f => f.GetType().FullName)
            .ToHashSet(StringComparer.Ordinal);
        var probeNames = (_services.GetService<IEnumerable<ICredentialHealthProbe>>() ?? [])
            .Select(p => p.GetType().FullName)
            .ToHashSet(StringComparer.Ordinal);
        var responseFeatureNames = (_services.GetService<IEnumerable<IResponseFeature>>() ?? [])
            .Select(f => f.GetType().FullName)
            .ToHashSet(StringComparer.Ordinal);

        RejectIfSectionConfigured(
            errors, "CredProx:Throttling",
            featureNames.Contains("CredProx.CredProxThrottleFeature"));
        RejectIfSectionConfigured(
            errors, "CredProx:Resilience",
            featureNames.Contains("CredProx.CredProxResilienceFeature"));
        var healthRegistered =
            probeNames.Contains("CredProx.TokenObtainableProbe")
            && probeNames.Contains("CredProx.CertificateExpiryProbe");
        RejectIfSectionConfigured(
            errors, "CredProx:Health",
            healthRegistered);
        RejectIfSectionConfigured(
            errors, "CredProx:Metering",
            responseFeatureNames.Contains("CredProx.CredProxMeteringResponseFeature"));
    }

    /// <summary>
    /// R2 (ADR-0007): a configured section whose feature never arrived refuses startup in
    /// the same shape as a credential Type without its package — the section names the
    /// package and the one call that brings the feature.
    /// A section written without settings under it (scalar value, null value, or empty
    /// object — all of them materialize as key entries, none as children) is the same
    /// trap by another road: it carries the operator's intent but registers no leg, so
    /// serving would leave the intended control silently inert. It refuses too, naming
    /// the shape; only the genuinely absent key leaves the leg off.
    /// </summary>
    private void RejectIfSectionConfigured(List<string> errors, string path, bool registered)
    {
        if (registered)
        {
            return;
        }

        var section = _configuration.GetSection(path);
        if (section.GetChildren().Any())
        {
            errors.Add(
                $"The '{path}' section needs the CredProx.Operations package: install it and call .AddOperations().");
            return;
        }

        if (section.Value is not null || KeyPresent(path))
        {
            errors.Add(
                $"The '{path}' section carries no settings under it: it was written as a single value "
                + "or an empty section, which registers nothing. Give the leg's options as child keys "
                + $"under '{path}', or remove the key to leave that leg off.");
        }
    }

    /// <summary>True when the configuration materializes the key at all, value or no value.</summary>
    private bool KeyPresent(string path) =>
        _configuration.AsEnumerable().Any(kv => kv.Key.Equals(path, StringComparison.OrdinalIgnoreCase));

    /// <inheritdoc />
    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    /// <summary>
    /// Rejects nested-brace secret declarations (<c>{secret:a{secret:b}c}</c> — a shape
    /// nothing resolves and scoping cannot bound) and warns on fully-dynamic ones
    /// (<c>secret:{partition}</c> — a shape that admits every name).
    /// </summary>
    private void ScanSecretDeclarations(IConfigurationSection credProxSection, List<string> errors)
    {
        foreach (var (path, value) in credProxSection.AsEnumerable())
        {
            if (value is null)
            {
                continue;
            }

            foreach (var name in SecretReferences.FindInValue(value))
            {
                if (name.Contains("{secret:", StringComparison.Ordinal))
                {
                    errors.Add(
                        $"The value at '{path}' declares a nested secret reference; secret references must not contain other references.");
                }
                else if (IsFullyDynamic(name))
                {
                    _logger.LogWarning(
                        "The value at '{Path}' declares the fully-dynamic secret shape '{Shape}', which admits every secret name; narrow the declaration.",
                        path, name);
                }
            }
        }
    }

    /// <summary>
    /// A declared name is fully dynamic when, with every <c>{placeholder}</c> segment
    /// removed, nothing literal remains — the shape then matches any name.
    /// </summary>
    private static bool IsFullyDynamic(string name)
    {
        if (!name.Contains('{', StringComparison.Ordinal))
        {
            return false;
        }

        var literal = new StringBuilder(name.Length);
        var inPlaceholder = false;
        foreach (var c in name)
        {
            if (c == '{')
            {
                inPlaceholder = true;
            }
            else if (c == '}')
            {
                inPlaceholder = false;
            }
            else if (!inPlaceholder)
            {
                literal.Append(c);
            }
        }

        return literal.Length == 0;
    }

    private void ValidateProxyMetadata(
        List<string> errors,
        CredentialRegistry? credentials,
        DestinationRegistry? destinations,
        ConnectionRegistry? connections,
        CallerRegistry? callers)
    {
        // Route ids across all providers, for caller operation Route references below.
        var routeIds = callers is null
            ? null
            : new HashSet<string>(
                _proxyConfigProviders.SelectMany(p => p.GetConfig().Routes).Select(r => r.RouteId),
                StringComparer.Ordinal);

        foreach (var provider in _proxyConfigProviders)
        {
            var proxyConfig = provider.GetConfig();

            foreach (var route in proxyConfig.Routes)
            {
                var metadata = route.Metadata;
                if (metadata is null)
                {
                    continue;
                }

                if (metadata.TryGetValue(CredProxMetadata.Credential, out var credentialName)
                    && !string.IsNullOrEmpty(credentialName))
                {
                    if (credentials is null || !credentials.TryGet(credentialName, out var binding))
                    {
                        errors.Add(
                            $"Route '{route.RouteId}' references unknown credential '{credentialName}' in {CredProxMetadata.Credential}.");
                    }
                    else if (binding.ConnectionName is { } connectionName
                        && (connections is null || !connections.TryGet(connectionName, out _)))
                    {
                        errors.Add(
                            $"The credential '{credentialName}' references unknown connection '{connectionName}' in its Connection option.");
                    }
                }

                if (metadata.TryGetValue(CredProxMetadata.Destination, out var destinationName)
                    && !string.IsNullOrEmpty(destinationName)
                    && (destinations is null || !destinations.TryGet(destinationName, out _)))
                {
                    errors.Add(
                        $"Route '{route.RouteId}' references unknown destination '{destinationName}' in {CredProxMetadata.Destination}.");
                }
            }

            foreach (var cluster in proxyConfig.Clusters)
            {
                if (cluster.Metadata is { } metadata
                    && metadata.TryGetValue(CredProxMetadata.Connection, out var connectionName)
                    && !string.IsNullOrEmpty(connectionName)
                    && (connections is null || !connections.TryGet(connectionName, out _)))
                {
                    errors.Add(
                        $"Cluster '{cluster.ClusterId}' references unknown connection '{connectionName}' in {CredProxMetadata.Connection}.");
                }
            }
        }

        // Caller operation entries may pin a route; a reference to a route that does not
        // exist would silently never match, so it fails startup (startup only — a reload
        // that removes a route leaves the caller registry serving, and the entry then
        // simply matches nothing, which is fail-closed).
        if (callers is not null && routeIds is not null)
        {
            foreach (var callerId in callers.CallerIds)
            {
                foreach (var rule in callers.Get(callerId).Operations)
                {
                    if (rule.Route is { } routeRef && !routeIds.Contains(routeRef))
                    {
                        errors.Add($"The caller '{callerId}' declares an operation for unknown route '{routeRef}'.");
                    }
                }
            }
        }
    }
}

using System.Diagnostics.CodeAnalysis;
using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Http;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Registers CredProx on a YARP reverse proxy builder.
/// </summary>
[Experimental("CREDPROX001")]
public static class CredProxReverseProxyBuilderExtensions
{
    // The fixed CredProx configuration topology: each subsection has its own
    // binder, which validates the keys inside it; the root check trusts
    // these names and rejects everything else. "CallerToken" and "CallerAuth" stay
    // listed even though the core (caller keys) and CredProx.Identity (caller tokens)
    // read (and validate) those sections — the names must bind for a config written
    // against 0.11.0 to start unchanged.
    private static readonly IReadOnlySet<string> CoreSections = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Audit", "CallerAuth", "CallerToken", "Callers", "Connections", "Credentials",
        "Destinations", "Errors", "Health", "KillSwitch", "Metering", "Resilience", "RouteMetadata", "Scrubbing", "Secrets", "Throttling",
    };

    /// <summary>
    /// Adds the full CredProx reverse-proxy leg with no configuration argument: the one
    /// configuration pass is the services entry, and this leg reads it
    /// back from DI. It refuses when <c>services.AddCredProx(configuration)</c> has not
    /// run first — a host that skipped the entry has passed no configuration at all.
    /// </summary>
    /// <param name="builder">The YARP reverse proxy builder.</param>
    /// <returns>The same <paramref name="builder"/>, for chaining.</returns>
    /// <exception cref="InvalidOperationException">
    /// The services entry has not run, or its configuration is no longer resolvable.
    /// </exception>
    public static IReverseProxyBuilder AddCredProx(this IReverseProxyBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);

        // The entry's marker is the proof the host passed its configuration, and the
        // marker instance carries that exact pass (AddCredProx stores it). Reading the
        // collection's IConfiguration instead would miss every web host: the host
        // builder registers IConfiguration by factory, so the entry's TryAdd keeps
        // that registration and no instance descriptor exists.
        var entryRan = false;
        IConfiguration? configuration = null;
        foreach (var descriptor in builder.Services)
        {
            if (descriptor.ServiceType == typeof(CoreDefaultsRegistered)
                && descriptor.ImplementationInstance is CoreDefaultsRegistered marker)
            {
                entryRan = true;
                configuration = marker.Configuration;
            }
            else if (descriptor.ServiceType == typeof(CoreDefaultsRegistered))
            {
                entryRan = true;
            }
        }

        if (!entryRan)
        {
            throw new InvalidOperationException(
                "The reverse-proxy CredProx leg requires the services entry first (ADR-0007): " +
                "call services.AddCredProx(builder.Configuration) before AddCredProx() " +
                "on the reverse-proxy builder.");
        }

        if (configuration is null)
        {
            throw new InvalidOperationException(
                "The reverse-proxy CredProx leg reads the configuration that " +
                "services.AddCredProx(configuration) stored, but the service collection " +
                "no longer resolves it.");
        }

        return builder.AddCredProx(configuration);
    }

    /// <summary>
    /// Adds the full CredProx request path on a YARP reverse proxy builder, taking the
    /// configuration explicitly. From 0.15 hosts use the no-argument leg, which reads the
    /// one configuration pass stored by the services entry; this
    /// overload stays for wiring that cannot go through the entry. The registrations are
    /// identical:
    /// <list type="bullet">
    /// <item>binds <c>CredProx:Destinations</c> and <c>CredProx:Connections</c> into their
    /// registries (startup-validated by <see cref="CredProxStartupValidator"/>);</item>
    /// <item>registers the built-in request features — destination resolution, header
    /// hygiene, credential attach — and the single <see cref="Yarp.ReverseProxy.Transforms.Builder.ITransformProvider"/>
    /// that runs the stage-ordered pipeline;</item>
    /// <item>replaces the forwarder client factory with
    /// <see cref="CredProxForwarderHttpClientFactory"/>, which applies per-connection client
    /// certificates and composes the outbound pipeline (refresh-on-401 innermost);</item>
    /// <item>serves the per-connection token client (<c>credprox-token:&lt;name&gt;</c>)
    /// carrying the connection's client certificate, used by a credential's
    /// <c>Connection</c> option — built from the live connection registry, so a connection
    /// added by a configuration reload works without a restart;</item>
    /// <item>registers <see cref="CredProxConfigValidator"/>, so every YARP configuration
    /// load — startup or reload — is checked against the live registries and a bad reload
    /// is refused rather than served.</item>
    /// </list>
    /// Call after <c>AddReverseProxy</c>: the default forwarder client factory is
    /// replaced, and the startup validator checks every route/cluster
    /// <c>CredProx.*</c> metadata reference before the proxy serves traffic.
    /// </summary>
    /// <param name="builder">The YARP reverse proxy builder.</param>
    /// <param name="configuration">The application configuration root.</param>
    /// <returns>The same <paramref name="builder"/>, for chaining.</returns>
    internal static IReverseProxyBuilder AddCredProx(
        this IReverseProxyBuilder builder,
        IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configuration);

        // The stage-ordered pipeline, independent of any configuration. (This leg must
        // not call the no-configuration overload: that one reads the entry's marker and
        // hands the configuration back here.)
        builder.Services.TryAddSingleton<CredProxPipeline>();

        var services = builder.Services;

        // Logging for the features, factory and startup validator; a no-op when the host
        // has already configured logging.
        services.AddLogging();

        var (coreOptions, scrubbingOptions) = AddStartupOptions(services, configuration);
        AddAuditRecorder(services, configuration, coreOptions);
        AddRegistries(services, configuration);
        AddBuiltInFeatures(services);
        AddForwarding(services, scrubbingOptions);
        AddValidators(services);

        // the completeness hold extended to the
        // YARP route table. Every IProxyConfigProvider registered up to this point is wrapped
        // in the hold - in the documented chain (README.md:24) LoadFromConfig runs first, so
        // its provider is covered. A provider registered after AddCredProx cannot be wrapped
        // here; the startup validator detects one and warns that it is not protected.
        WrapProxyConfigProviders(services, configuration);

        return builder;
    }

    /// <summary>Rejects unknown <c>CredProx:*</c> keys and binds the core, scrubbing and errors options.</summary>
    private static (CredProxCoreOptions Core, CredProxScrubbingOptions Scrubbing) AddStartupOptions(
        IServiceCollection services, IConfiguration configuration)
    {
        // A misspelled key at this level — an options property or a whole section
        // name ("Throteling", "Credentails") — silently disables the feature it was meant to
        // configure. Everything outside the fixed CredProx topology is rejected; each listed
        // subsection validates its own contents. CredProx's own add-ons (AzureKeyVault,
        // Testing) add no sections — they use Credentials and Secrets.
        // The core options are bound once, here; CredProxCoreOptionsValidator checks their
        // bounds in the startup gate, so a bad value is reported with every other problem.
        var coreOptions = ConfigSectionBinder.Bind<CredProxCoreOptions>(configuration, "CredProx", CoreSections);
        services.TryAddSingleton(coreOptions);
        // the instance-wide measured-body aggregate bound.
        services.TryAddSingleton<AggregateBodyCounter>();

        // response secret scrubbing — on by default (the caller never sees
        // the credential, reflected responses included); CredProx:Scrubbing:Enabled=false
        // opts out. Unknown keys inside the section would bind to nothing, and FailClosed
        // without Enabled could refuse nothing — both refuse startup.
        var scrubbingOptions = ConfigSectionBinder.BindAtStartup(
            configuration, "CredProx:Scrubbing", new CredProxScrubbingOptionsValidator());
        services.TryAddSingleton(scrubbingOptions);

        // vendor error normalisation — on by default, the caller's error
        // payload preserved in the vendor_detail member; CredProx:Errors:Enabled=false
        // opts out globally, route metadata CredProx.ErrorNormalisation="off" per route.
        // Unknown keys inside the section and a non-positive cap refuse startup.
        var errorsOptions = ConfigSectionBinder.BindAtStartup(
            configuration, "CredProx:Errors", new CredProxErrorsOptionsValidator());
        services.TryAddSingleton(errorsOptions);

        // route-metadata claim check — Warn by default, Refuse opts in; an unknown
        // value refuses startup like every other bound section.
        var routeMetadataOptions = ConfigSectionBinder.BindAtStartup(
            configuration, "CredProx:RouteMetadata", new RouteMetadataOptionsValidator());
        services.TryAddSingleton(routeMetadataOptions);

        // The core claims its own route metadata keys; add-ons claim theirs the same
        // way. Typed holders, not instances: TryAddEnumerable dedupes instance
        // descriptors by service type, which would drop the second package's claims.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRouteMetadataClaims, CoreRouteMetadataClaims>());

        return (coreOptions, scrubbingOptions);
    }

    /// <summary>Registers the audit recorder every processed request reports to.</summary>
    private static void AddAuditRecorder(
        IServiceCollection services, IConfiguration configuration, CredProxCoreOptions coreOptions)
    {
        // The audit recorder: always resolvable so the transform
        // provider can observe every processed request; a no-op until a sink is
        // registered (AddCredProxAudit adds the built-in ILogger sink).
        services.TryAddSingleton(sp => new CredProxAuditRecorder(
            sp.GetServices<IAuditSink>(),
            sp.GetService<CredProxAuditOptions>() ?? new CredProxAuditOptions(),
            sp.GetService<TimeProvider>() ?? TimeProvider.System,
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<CredProxAuditRecorder>>(),
            coreOptions,
            configuration));
    }

    /// <summary>Registers the partition sources and the reload-aware destination, connection and kill-switch registries.</summary>
    private static void AddRegistries(IServiceCollection services, IConfiguration configuration)
    {
        // Partition sources: the built-in header scheme; plugins add factories.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IPartitionSourceFactory, HeaderPartitionSourceFactory>());

        // Destination and connection registries: bound eagerly at startup by the provider
        // then rebound on configuration changes. Resolving
        // the registry itself yields the live view.
        services.TryAddSingleton(sp => new DestinationBinder(
            configuration, sp.GetServices<IPartitionSourceFactory>()));
        services.TryAddSingleton(sp => new DestinationRegistryProvider(
            sp.GetRequiredService<DestinationBinder>(),
            sp.GetRequiredService<ISecretSource>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<DestinationRegistryProvider>>(),
            configuration,
            sp.GetRequiredService<ReloadHoldGate>()));
        services.AddTransient(sp => sp.GetRequiredService<DestinationRegistryProvider>().Current);

        services.TryAddSingleton(sp => new ConnectionBinder(
            configuration,
            sp.GetRequiredService<SecretAccessorFactory>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>()));
        services.TryAddSingleton(sp => new ConnectionRegistryProvider(
            sp.GetRequiredService<ConnectionBinder>(),
            sp.GetRequiredService<ISecretSource>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<ConnectionRegistryProvider>>(),
            configuration,
            sp.GetRequiredService<ReloadHoldGate>()));
        services.AddTransient(sp => sp.GetRequiredService<ConnectionRegistryProvider>().Current);

        // The kill switch: clusters and callers taken out of service by config
        // live across reloads; a failed rebind keeps the previous switch state guarding.
        // The startup validator resolves the registry eagerly, so a bad KillSwitch section
        // fails startup like every other section.
        services.TryAddSingleton(sp => new KillSwitchBinder(configuration));
        services.TryAddSingleton(sp => new KillSwitchRegistryProvider(
            sp.GetRequiredService<KillSwitchBinder>(),
            sp.GetRequiredService<ISecretSource>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<KillSwitchRegistryProvider>>(),
            configuration));
        services.AddTransient(sp => sp.GetRequiredService<KillSwitchRegistryProvider>().Current);
    }

    /// <summary>Registers the built-in request and response features.</summary>
    private static void AddBuiltInFeatures(IServiceCollection services)
    {
        // Built-in request features; the pipeline orders them by declared stage.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestFeature, KillSwitchFeature>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestFeature, DestinationResolutionFeature>(
            sp => new DestinationResolutionFeature(sp.GetRequiredService<DestinationRegistryProvider>())));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestFeature, HeaderHygieneFeature>());
        // the query-parameter key never travels to the vendor — same ShapeHeaders
        // stage as header hygiene, different resource (the outbound query, not headers).
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IRequestFeature, QueryParameterKeyStripFeature>());
        // On a credentialed route the caller may ask only for a response the scrubber can
        // read whole; same stage, before credential attach and signing.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestFeature, ScrubbableResponseFeature>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestFeature, CredentialAttachFeature>());

        // The built-in response features: secret scrubbing, then vendor
        // error normalisation. The pipeline orders response features by
        // declared stage and pins the scrubber first inside its stage — so within
        // Stage.ShapeResponse the normaliser runs after the scrubber and can only ever
        // embed already-scrubbed bytes in vendor_detail, whatever order these
        // registrations land in.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IResponseFeature, ResponseScrubFeature>());
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IResponseFeature, ErrorNormalisationFeature>());
    }

    /// <summary>Registers the transform adapter, the forwarder client factory and the per-connection token clients.</summary>
    private static void AddForwarding(IServiceCollection services, CredProxScrubbingOptions scrubbingOptions)
    {
        // The single transform adapter that runs the pipeline per request.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<Yarp.ReverseProxy.Transforms.Builder.ITransformProvider, CredProxTransformProvider>(
            sp => new CredProxTransformProvider(
                sp.GetRequiredService<CredProxPipeline>(),
                sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<CredProxTransformProvider>>(),
                sp.GetRequiredService<CredProxAuditRecorder>(),
                scrubbingOptions)));

        // The CredProx forwarder client factory replaces YARP's default (registered by
        // AddReverseProxy before this call, hence Replace).
        services.Replace(ServiceDescriptor.Singleton<IForwarderHttpClientFactory>(
            sp => new CredProxForwarderHttpClientFactory(sp)));

        // Per-connection token clients: a credential's Connection option selects
        // credprox-token:<name>, whose primary handler carries the connection's client
        // certificate. The filter builds it from the live connection registry at
        // handler-creation time, so a connection added by a configuration
        // reload gets its certificate-carrying client without a restart; IHttpClientFactory
        // recreates primary handlers on their expiry, so a rotated certificate is picked
        // up the same way.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHttpMessageHandlerBuilderFilter, CredProxTokenClientFilter>());
    }

    /// <summary>Registers the reload-time validator and the startup gates.</summary>
    private static void AddValidators(IServiceCollection services)
    {
        // The reload-time validator registers here AND at the services entry: hosts that
        // use only one of the two entries still get it, and the typed descriptor dedupes
        // the two registrations into one.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IConfigValidator, CredProxConfigValidator>());

        // Reload-time validation: YARP runs registered IConfigValidators on
        // every load and refuses a load that fails, keeping the previous configuration
        // serving. The startup gate below still aggregates everything into one startup
        // failure.

        // The startup gate: eager binds, secret-reference validation and metadata
        // cross-checks before the first request is served.
        services.TryAddSingleton(sp => new CredProxStartupValidator(
            sp,
            sp.GetServices<IProxyConfigProvider>(),
            sp.GetRequiredService<IConfiguration>(),
            sp.GetRequiredService<SecretReferenceValidator>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<CredProxStartupValidator>>()));
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IHostedService, CredProxStartupValidator>(
            sp => sp.GetRequiredService<CredProxStartupValidator>()));

        // ADR-0005 fail-closed pair to the binder's check: callers declared under
        // CredProx:Callers with no caller authenticator registered refuse startup —
        // evaluated at startup, not in an extension, because the authenticator may be
        // registered by any extension in any order.
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IHostedService, CallerAuthenticatorStartupGuard>());
    }

    /// <summary>
    /// Decorates each <see cref="Yarp.ReverseProxy.Configuration.IProxyConfigProvider"/>
    /// registration present at call time with <see cref="CompletenessHeldProxyConfigProvider"/>.
    /// The original registration moves to its own implementation type (MS DI builds internal
    /// types such as YARP's <c>ConfigurationConfigProvider</c> without reflection) behind a
    /// <see cref="ProxyConfigOriginalHolder"/>; the wrapper resolves its inner from the holder
    /// with the same registration index, since enumerables preserve registration order. With no
    /// file-backed secret source there is no completeness tracker, and the wrapper passes
    /// through. The configuration is closed over from this leg's argument — the same instance
    /// every other registration here reads and the instance the completeness tracker observes —
    /// never resolved from the provider: a web host registers <see cref="IConfiguration"/> by
    /// factory and a hand-built container may not register it at all, so resolving it would
    /// fail exactly where the no-argument overload's marker comment says the collection's
    /// <see cref="IConfiguration"/> cannot be trusted. The provider list YARP consumes is
    /// otherwise untouched.
    /// a descriptor this pass cannot re-add exactly is never removed.
    /// Keyed registrations report <see cref="ServiceDescriptor.ImplementationType"/>
    /// <see cref="ServiceDescriptor.ImplementationInstance"/> and
    /// <see cref="ServiceDescriptor.ImplementationFactory"/> all null (their data lives
    /// behind the Keyed* properties) and a re-add would drop the key, so they stay in place
    /// unwrapped; so does any other unrecognized shape. Their names go to the startup
    /// validator through <see cref="ProxyConfigUnwrappedRegistrations"/>, which merges them
    /// into the one Warning that names unprotected providers. Two registrations of one
    /// implementation type stay two instances: each holder takes its own slot of that
    /// implementation type's enumerable instead of <c>GetRequiredService</c>'s last.
    /// </summary>
    // Kept whole: DI descriptor rewriting whose steps mutate one descriptor list in order.
    private static void WrapProxyConfigProviders(IServiceCollection services, IConfiguration configuration)
    {
        var originals = services.Where(d => d.ServiceType == typeof(IProxyConfigProvider)).ToArray();
        if (originals.Length == 0)
        {
            return;
        }

        var skippedNames = new List<string>();
        var readdable = new List<ServiceDescriptor>();
        foreach (var descriptor in originals)
        {
            if (descriptor.ServiceKey is not null)
            {
                var keyedType = descriptor.KeyedImplementationType
                    ?? descriptor.KeyedImplementationInstance?.GetType()
                    ?? descriptor.KeyedImplementationFactory?.Method.ReturnType;
                skippedNames.Add(
                    $"{keyedType?.FullName ?? "a keyed factory registration"} (key \"{descriptor.ServiceKey}\")");
                continue;
            }

            if (descriptor.ImplementationType is null
                && descriptor.ImplementationInstance is null
                && descriptor.ImplementationFactory is null)
            {
                skippedNames.Add("a registration of an unrecognized descriptor shape");
                continue;
            }

            readdable.Add(descriptor);
        }

        foreach (var descriptor in readdable)
        {
            services.Remove(descriptor);
        }

        if (skippedNames.Count > 0)
        {
            services.AddSingleton(new ProxyConfigUnwrappedRegistrations(skippedNames));
        }

        var wrappedIndex = 0;
        var sameTypeSlots = new Dictionary<Type, int>();
        foreach (var descriptor in readdable)
        {
            if (descriptor.ImplementationType is { } implementationType)
            {
                services.Add(ServiceDescriptor.Describe(
                    implementationType, implementationType, descriptor.Lifetime));
                // GetRequiredService(type) hands back only the LAST registration of a
                // double-registered type; the implementation-type enumerable is registration
                // ordered, so each holder takes its own slot and same-type doubles survive.
                var slot = sameTypeSlots.TryGetValue(implementationType, out var seen) ? seen : 0;
                sameTypeSlots[implementationType] = slot + 1;
                services.AddSingleton<ProxyConfigOriginalHolder>(
                    sp => new ProxyConfigOriginalHolder(
                        sp.GetServices(implementationType).Cast<IProxyConfigProvider>().ElementAt(slot)));
            }
            else if (descriptor.ImplementationInstance is { } instance)
            {
                services.AddSingleton(new ProxyConfigOriginalHolder((IProxyConfigProvider)instance));
            }
            else if (descriptor.ImplementationFactory is { } factory)
            {
                services.AddSingleton(sp => new ProxyConfigOriginalHolder(
                    (IProxyConfigProvider)factory(sp)));
            }
            else
            {
                continue; // unreachable: the pre-pass above kept only re-addable shapes here
            }

            var index = wrappedIndex++;
            services.AddSingleton<IProxyConfigProvider>(sp => new CompletenessHeldProxyConfigProvider(
                sp.GetServices<ProxyConfigOriginalHolder>().ElementAt(index).Inner,
                (sp.GetRequiredService<ISecretSource>() as IConfigurationBackedSecretSource)?.Completeness,
                configuration,
                sp.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>()
                    .CreateLogger(typeof(CompletenessHeldProxyConfigProvider).FullName!)));
        }
    }
}

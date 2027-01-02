using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Yarp.ReverseProxy.Configuration;

namespace CredProx;

/// <summary>
/// The AI package's service registrations: the built-in provider usage readers and
/// the fail-closed usage-format config validator. The generic metering leg stays in
/// CredProx.Operations and consumes <see cref="IUsageReader"/> from
/// CredProx.Abstractions; this package owns the readers and the format check.
/// </summary>
[Experimental("CREDPROX001")]
internal static class CredProxAiServiceCollectionExtensions
{
    internal static IServiceCollection AddCredProxAiUsageMetering(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        // Built-in provider readers first; a host's own transient IUsageReader registrations
        // are considered alongside them. One fresh reader per response. Selection matches
        // Format against the route's named format, so registration order no longer decides
        // which vendor parses a response.
        services.TryAddEnumerable(ServiceDescriptor.Transient<IUsageReader, AnthropicJsonUsageReader>());
        services.TryAddEnumerable(ServiceDescriptor.Transient<IUsageReader, AnthropicSseUsageReader>());
        services.TryAddEnumerable(ServiceDescriptor.Transient<IUsageReader, OpenAiJsonUsageReader>());
        services.TryAddEnumerable(ServiceDescriptor.Transient<IUsageReader, OpenAiSseUsageReader>());
        // Fail-closed usage-format check: YARP runs every registered
        // IConfigValidator at startup and on every reload, so a route naming a format no
        // reader declares is refused at both moments, naming the route id and the value.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IConfigValidator, CredProxUsageFormatConfigValidator>());
        // The package claims its own route metadata keys, so the core's claim check never
        // calls them unclaimed while AddAi is in play. Typed holder, not an instance:
        // TryAddEnumerable dedupes instance descriptors by service type.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRouteMetadataClaims, AiRouteMetadataClaims>());
        return services;
    }

    /// <summary>
    /// The model allow-list leg: binds the package's own top-level
    /// <c>CredProxAI:Models</c> section (unknown keys refused first, the same binder the
    /// add-ons share) and registers the request-stage feature. The feature is opt-in per
    /// route through the <c>CredProx.AI.Models</c> route metadata; the section is read
    /// only by this call, so a host that never calls <c>AddAi</c> leaves it inert.
    /// </summary>
    internal static IServiceCollection AddCredProxAiModels(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(configuration);
        var options = AiSectionBinder.Bind<AiModelsOptions>(configuration, "CredProxAI:Models");
        services.TryAddSingleton(options);
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IRequestFeature, ModelAllowListFeature>());
        // The model-form check rides the usage-format validator above: YARP hands the
        // config manager ONE IConfigValidator (the last registered), so a second
        // validator would steal the slot instead of adding a check.
        return services;
    }

    /// <summary>
    /// The credential key-pool leg: the <c>KeyPool</c> credential type, its validator and
    /// the response feature that cools the key the vendor answered <c>429</c> for. The
    /// type registers through the core's one-registration-per-type-name helper, so a host
    /// that already registered a <c>KeyPool</c> itself keeps its own.
    /// </summary>
    internal static IServiceCollection AddCredProxAiPools(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.AddCredProxCredentialType<KeyPoolProvider, KeyPoolOptions>("KeyPool");
        services.TryAddSingleton<
            Microsoft.Extensions.Options.IValidateOptions<KeyPoolOptions>, KeyPoolOptionsValidator>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IResponseFeature, KeyPoolResponseFeature>());
        return services;
    }
}
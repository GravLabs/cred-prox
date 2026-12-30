using Microsoft.Extensions.DependencyInjection;

namespace CredProx;

/// <summary>Registers the internal marker types that make a registration run once per
/// collection.</summary>
internal static class MarkerServiceCollectionExtensions
{
    /// <summary>Registers <typeparamref name="T"/> unless any descriptor already serves it.
    /// Returns true when this call added it, false when an earlier pass had.</summary>
    internal static bool TryAddMarker<T>(this IServiceCollection services)
        where T : class
    {
        if (services.Any(d => d.ServiceType == typeof(T)))
        {
            return false;
        }

        services.AddSingleton<T>();
        return true;
    }

    /// <summary>As <see cref="TryAddMarker{T}(IServiceCollection)"/>, registering
    /// <paramref name="instance"/> as the marker.</summary>
    internal static bool TryAddMarker<T>(this IServiceCollection services, T instance)
        where T : class
    {
        if (services.Any(d => d.ServiceType == typeof(T)))
        {
            return false;
        }

        services.AddSingleton(instance);
        return true;
    }
}

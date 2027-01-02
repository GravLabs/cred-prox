using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Binds one configuration section into an options type with the core's startup
/// discipline: an unknown key under the section refuses startup instead of being
/// silently dropped. The package is built on the public surface only (ADR-0012), so the
/// check lives here: the section's top-level keys must be properties of the options
/// type, case-insensitively like configuration keys; blocks under a dictionary property
/// are the caller's own keys and are not checked; blocks under a structured property are
/// walked with that property's own keys.
/// </summary>
internal static class AiSectionBinder
{
    internal static TOptions Bind<TOptions>(IConfiguration configuration, string path)
        where TOptions : class, new()
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var section = configuration.GetSection(path);
        var errors = new List<string>();
        RejectRecursive(section, typeof(TOptions), $"'{path}' section", errors);
        if (errors.Count > 0)
        {
            throw new OptionsValidationException(typeof(TOptions).Name, typeof(TOptions), errors);
        }

        var options = new TOptions();
        section.Bind(options);
        return options;
    }

    private static HashSet<string> AllowedKeys(Type optionsType) =>
        optionsType.GetProperties()
            .Select(p => p.Name)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    private static void RejectRecursive(
        IConfigurationSection section, Type optionsType, string where, List<string> errors)
    {
        var allowed = AllowedKeys(optionsType);
        foreach (var child in section.GetChildren())
        {
            if (!allowed.Contains(child.Key))
            {
                errors.Add(
                    $"The credential section {where} declares the unknown configuration key '{child.Key}'. "
                    + "An unknown key is ignored by the binder, which would silently drop the setting it was "
                    + "meant to control — fix the spelling or remove the key.");
                continue;
            }

            var property = optionsType.GetProperties()
                .First(p => string.Equals(p.Name, child.Key, StringComparison.OrdinalIgnoreCase));
            if (IsStructured(property.PropertyType) && child.GetChildren().Any())
            {
                RejectRecursive(child, property.PropertyType, $"{where} -> '{child.Key}'", errors);
            }
        }
    }

    private static bool IsStructured(Type type) =>
        type.IsClass
        && type != typeof(string)
        && !typeof(System.Collections.IEnumerable).IsAssignableFrom(type);
}
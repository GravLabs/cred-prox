using CredProx;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// Binds an add-on configuration section the one way every section is bound: unknown keys
/// are refused first (they would bind to nothing), then the section is bound and, when a
/// validator is given, every failure is thrown together so a bad setting fails startup.
/// </summary>
internal static class OperationsSectionBinder
{
    internal static TOptions Bind<TOptions>(IConfiguration configuration, string path, IValidateOptions<TOptions>? validator = null)
        where TOptions : class, new()
    {
        CredProxConfigValidation.RejectUnknownKeysAtStartup(configuration, path, typeof(TOptions));

        var options = new TOptions();
        configuration.GetSection(path).Bind(options);
        var validation = validator?.Validate(null, options);
        if (validation is { Failed: true })
        {
            throw new OptionsValidationException(typeof(TOptions).Name, typeof(TOptions), validation.Failures);
        }

        return options;
    }
}

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// The core's one way to read a fixed <c>CredProx:*</c> section at startup: reject unknown
/// keys, bind, validate, and refuse with every value problem at once. Each section that
/// follows this shape states only its path and its validator, so the order of the steps and
/// the refusal's shape cannot drift between sections.
/// </summary>
internal static class ConfigSectionBinder
{
    /// <summary>
    /// Binds <c>configuration.GetSection(path)</c> into a new <typeparamref name="TOptions"/>,
    /// after the unknown-key walk and before <paramref name="validator"/> runs. Value
    /// failures are thrown as one <see cref="OptionsValidationException"/> named
    /// <c>CredProx</c>, the name every core startup refusal carries.
    /// </summary>
    public static TOptions BindAtStartup<TOptions>(
        IConfiguration configuration,
        string path,
        IValidateOptions<TOptions>? validator = null)
        where TOptions : class, new()
    {
        ConfigKeyValidator.RejectUnknownKeysAtStartup(configuration, path, typeof(TOptions));

        var options = new TOptions();
        configuration.GetSection(path).Bind(options);

        if (validator?.Validate(Options.DefaultName, options) is { Failed: true } result)
        {
            throw new OptionsValidationException("CredProx", typeof(TOptions), result.Failures);
        }

        return options;
    }
}

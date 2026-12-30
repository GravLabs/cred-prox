using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Startup validation for <see cref="CredProxErrorsOptions"/>. A cap at or below zero would
/// mean "normalise nothing" by a confusing route, so it refuses startup instead.
/// </summary>
internal sealed class CredProxErrorsOptionsValidator : IValidateOptions<CredProxErrorsOptions>
{
    public ValidateOptionsResult Validate(string? name, CredProxErrorsOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string> failures = [];
        if (options.MaxNormalisedBodyBytes <= 0)
        {
            failures.Add("CredProx:Errors:MaxNormalisedBodyBytes must be greater than 0.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}

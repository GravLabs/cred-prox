using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// The bounds of <see cref="CredProxCoreOptions"/>. A negative aggregate body cap would silently
/// mean "disabled", so it is refused like the other option checks. The startup gate runs this
/// on the bound instance and reports its failures with every other startup problem.
/// </summary>
internal sealed class CredProxCoreOptionsValidator : IValidateOptions<CredProxCoreOptions>
{
    public ValidateOptionsResult Validate(string? name, CredProxCoreOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string> failures = [];
        if (options.MaxAggregateBodyBytes < 0)
        {
            failures.Add("CredProx:MaxAggregateBodyBytes must be >= 0 (0 disables the aggregate body bound).");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}

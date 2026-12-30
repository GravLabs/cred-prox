using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Startup validation for <see cref="CredProxScrubbingOptions"/>. <c>FailClosed</c> without
/// <c>Enabled</c> is a contradiction: with scrubbing off nothing is ever inspected, so the
/// fail-closed setting could refuse nothing while the host believes it is armed.
/// </summary>
internal sealed class CredProxScrubbingOptionsValidator : IValidateOptions<CredProxScrubbingOptions>
{
    public ValidateOptionsResult Validate(string? name, CredProxScrubbingOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string> failures = [];
        if (options.FailClosed && !options.Enabled)
        {
            failures.Add(
                "CredProx:Scrubbing:FailClosed=true requires CredProx:Scrubbing:Enabled=true — with scrubbing "
                + "disabled nothing is inspected, so fail-closed can refuse nothing. Set "
                + "CredProx:Scrubbing:Enabled=true, or remove the FailClosed setting.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}

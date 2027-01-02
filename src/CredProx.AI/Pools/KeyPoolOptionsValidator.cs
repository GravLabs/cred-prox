using System.Diagnostics.CodeAnalysis;
using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Fail-closed validation of a <c>KeyPool</c> credential: a name, at least one secret
/// reference, and a positive cooldown. A pool that cannot name its keys or cool them is
/// refused at startup and on every reload, like every other credential type.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class KeyPoolOptionsValidator : IValidateOptions<KeyPoolOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, KeyPoolOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        var errors = new List<string>();
        if (string.IsNullOrEmpty(options.Name))
        {
            errors.Add("KeyPool requires a Name.");
        }

        if (options.Secrets.Count == 0)
        {
            errors.Add("KeyPool requires at least one Secret.");
        }

        for (var i = 0; i < options.Secrets.Count; i++)
        {
            if (string.IsNullOrEmpty(options.Secrets[i]))
            {
                errors.Add($"KeyPool Secrets[{i}] is empty.");
            }
        }

        if (options.CooldownSeconds <= 0)
        {
            errors.Add($"KeyPool CooldownSeconds must be positive (got {options.CooldownSeconds}).");
        }

        return errors.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(errors);
    }
}
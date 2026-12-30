using Microsoft.Extensions.Options;

/// <summary>
/// Checks the pagination caps at startup and reports every problem at once.
/// </summary>
public sealed class PaginationOptionsValidator : IValidateOptions<PaginationOptions>
{
    /// <inheritdoc />
    public ValidateOptionsResult Validate(string? name, PaginationOptions options)
    {
        var failures = new List<string>();
        if (options.MaxPages < 1)
        {
            failures.Add("Pagination:MaxPages must be at least 1.");
        }

        if (options.MaxBytes < 1)
        {
            failures.Add("Pagination:MaxBytes must be at least 1.");
        }

        if (string.IsNullOrWhiteSpace(options.ItemsProperty))
        {
            failures.Add("Pagination:ItemsProperty must name the JSON array the pages carry.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }
}

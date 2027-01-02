using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>Refuses any <c>UnknownKeys</c> value that is not <c>Warn</c> or <c>Refuse</c>.</summary>
internal sealed class RouteMetadataOptionsValidator : IValidateOptions<RouteMetadataOptions>
{
    public ValidateOptionsResult Validate(string? name, RouteMetadataOptions options) =>
        options.UnknownKeys is "Warn" or "Refuse"
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(
                $"CredProx:RouteMetadata:UnknownKeys must be Warn or Refuse, not '{options.UnknownKeys}'.");
}
using System.Net;
using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Startup validation for <see cref="CallerTokenOptions"/>: the issuer and audience the
/// default handler pins, the loopback-only <c>RequireHttpsMetadata</c> opt-out, and a usable
/// <c>MaxTokenAge</c>. Every failure is collected, so a section with several problems is
/// refused once, naming all of them.
/// </summary>
/// <param name="defaultHandler">
/// Whether the stock JWT bearer handler validates the tokens. A host that registers its own
/// scheme decides who signs and for which API itself, so the issuer, audience and opt-out
/// checks apply only to the default handler; the token-age bound applies to both.
/// </param>
internal sealed class CallerTokenOptionsValidator(bool defaultHandler) : IValidateOptions<CallerTokenOptions>
{
    public ValidateOptionsResult Validate(string? name, CallerTokenOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string> failures = [];

        // Missing Authority or Audience is not a defaultable choice: without an authority
        // nothing pins who signs, and without an audience a token minted for any other
        // API passes.
        if (defaultHandler)
        {
            if (string.IsNullOrWhiteSpace(options.Authority))
            {
                failures.Add(
                    $"The CallerToken section requires '{nameof(CallerTokenOptions.Authority)}' — "
                    + "the OIDC authority whose published keys validate caller tokens.");
            }

            if (string.IsNullOrWhiteSpace(options.Audience))
            {
                failures.Add(
                    $"The CallerToken section requires '{nameof(CallerTokenOptions.Audience)}' — "
                    + "a caller token minted for any other API would otherwise pass.");
            }

            // The offline opt-out must not survive the copy: false is accepted only for an
            // http Authority on a loopback host — the local issuer stub this key exists for.
            // Any other Authority keeps the https requirement, so a dev setting left in a
            // production config refuses startup instead of quietly accepting a forged key set.
            // A missing Authority is already reported above.
            if (!options.RequireHttpsMetadata
                && !string.IsNullOrWhiteSpace(options.Authority)
                && !IsLoopbackHttpAuthority(options.Authority))
            {
                failures.Add(
                    $"'{nameof(CallerTokenOptions.RequireHttpsMetadata)}' is false but '{nameof(CallerTokenOptions.Authority)}' "
                    + $"is '{options.Authority}' — the opt-out holds only for an http Authority on a loopback "
                    + "host (localhost, 127.0.0.1, ::1). It exists for a local issuer stub; any other issuer must be "
                    + "reached over https.");
            }
        }

        // A MaxTokenAge the operator cannot have meant is worse than none: the config
        // binder reads a bare "15" as 15 DAYS (~1440x the intended minutes), a zero or
        // negative limit 401s every caller token forever behind a generic detail, and a
        // day-scale limit is not the short-lived bound this knob exists to enforce.
        if (options.MaxTokenAge is { } maxAge
            && (maxAge <= TimeSpan.Zero || maxAge >= TimeSpan.FromDays(1)))
        {
            failures.Add(
                $"The CallerToken section sets '{nameof(CallerTokenOptions.MaxTokenAge)}' to '{maxAge}', "
                + "which is not a usable maximum token age — it must be greater than zero and less than 24 h. "
                + "Write the value as d.HH:mm:ss; a bare number is read as days, so 15 minutes is '00:15:00'.");
        }

        return failures.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(failures);
    }

    // The only Authority shape the RequireHttpsMetadata opt-out serves: an explicit http
    // URL whose host is loopback — localhost, any 127/8 address, or ::1. A relative or
    // unparseable Authority is not that shape, so it refuses under the opt-out too.
    private static bool IsLoopbackHttpAuthority(string? authority)
    {
        if (!Uri.TryCreate(authority, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.Ordinal))
        {
            return false;
        }

        var host = uri.Host;
        if (string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (host.Length > 2 && host[0] == '[')
        {
            host = host[1..^1]; // Uri.Host keeps the brackets of an IPv6 literal
        }

        return IPAddress.TryParse(host, out var address) && IPAddress.IsLoopback(address);
    }
}

using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Usage-metering options, bound from <c>CredProx:Metering</c> at startup (M50, ADR-0008).
/// The metering leg arms through <c>.AddOperations()</c> when this section is present —
/// the section's presence is the switch, as for the other Operations legs. LLM token
/// counting is a further per-route opt-in through
/// <see cref="CredProxMetering.UsageRouteMetadata"/>.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CredProxMeteringOptions
{
    /// <summary>
    /// Maximum response-body bytes parsed for a token usage report on opted-in routes.
    /// Bytes beyond the window still reach the caller unchanged and usage past the window
    /// counts as unmetered — never guessed. Bounds the peek's parse memory; the caller's
    /// stream is never buffered.
    /// </summary>
    public long MaxUsageParseBytes { get; set; } = 1024 * 1024;

    /// <summary>
    /// Ceiling for ONE reported token field on opted-in routes (M56 security pass, F-1).
    /// A report above it is refused: the field stays exactly as if that report had never
    /// arrived — never clamped, because a clamped number would still bill a fake one —
    /// and the refusal is counted in <c>credprox.usage.rejected_reports</c>. The default,
    /// 100000000, sits far above any token count a real provider reports for a single
    /// field; raise it only against a vendor that legitimately bills larger single
    /// counts. Must be positive.
    /// </summary>
    public long MaxReportedTokensPerField { get; set; } = 100_000_000;
}

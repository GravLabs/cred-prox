namespace CredProx;

/// <summary>
/// The metering tag names the AI package's own instruments write. They mirror the
/// core's metering tag names exactly — same wire names, same values — so listeners see
/// one tag vocabulary across the meter; the AI package declares its own copies because
/// the package is built on the public surface only (ADR-0012).
/// </summary>
internal static class AiMeteringTags
{
    internal const string AnonymousCaller = "anonymous";
    internal const string CallerTag = "credprox.caller";
    internal const string CredentialTag = "credprox.credential";
    internal const string RejectedReasonTag = "credprox.reason";
    internal const string AboveCeilingReason = "above_ceiling";
}
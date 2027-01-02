namespace CredProx;

/// <summary>
/// The <c>credprox.*</c> problem codes the core and Identity packages answer with. Callers branch
/// on these values, so they are public contract: each one is written once here and catalogued in
/// <c>docs/reference/errors.md</c>.
/// </summary>
internal static class ProblemCodes
{
    internal const string BodyTooLargeToSign = "credprox.body_too_large_to_sign";
    internal const string CallerDisabled = "credprox.caller_disabled";
    internal const string CallerThrottled = "credprox.caller_throttled";
    internal const string CallerUnauthenticated = "credprox.caller_unauthenticated";
    internal const string CanonicalAmbiguous = "credprox.canonical_ambiguous";
    internal const string ConsentRequired = "credprox.consent_required";
    internal const string CredentialUnavailable = "credprox.credential_unavailable";
    internal const string InboundTokenInvalid = "credprox.inbound_token_invalid";
    internal const string MethodOverride = "credprox.method_override";
    internal const string InboundTokenMissing = "credprox.inbound_token_missing";
    internal const string KeyPoolCooled = "credprox.key_pool_cooled";
    internal const string InternalError = "credprox.internal_error";
    internal const string OperationNotAllowed = "credprox.operation_not_allowed";
    internal const string PartitionNotAllowed = "credprox.partition_not_allowed";
    internal const string ResponseUninspectable = "credprox.response_uninspectable";
    internal const string UpgradeRefused = "credprox.upgrade_refused";
    internal const string VendorDisabled = "credprox.vendor_disabled";
    internal const string VendorError = "credprox.vendor_error";
}

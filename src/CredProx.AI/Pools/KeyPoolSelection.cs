namespace CredProx;

/// <summary>
/// The opaque selection a <c>KeyPool</c> provider records per request: which position in
/// the pool this request took, the credential it belongs to, and the pool's configured
/// cooldown default for a <c>429</c> without a usable <c>Retry-After</c>. The core carries
/// it untouched from the attach step to the response features; only the pool reads it.
/// </summary>
internal sealed record KeyPoolSelection(string CredentialName, int Position, TimeSpan DefaultCooldown);
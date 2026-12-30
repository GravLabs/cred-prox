using Microsoft.Extensions.Configuration;

namespace CredProx;

/// <summary>
/// Internal marker for a secret source whose values come from a configuration root: the
/// root's reload token already IS that source's change signal. A consumer that watches
/// both the source and that same root must register only one watch, or every reload
/// arrives twice. Deliberately internal — third-party sources keep the general shape of
/// two independent signals, and see <c>CallerRegistryProvider</c> for how a host with one
/// handles a reload that presents a fresh signal to the second watch. The capture member
/// keeps the source's resolved snapshot current: the source itself recaptures eagerly in
/// its own reload callback and, because callback order proves nothing, on every read that
/// finds the pairing token fired - the source owns the capture, no registry drives it.
/// </summary>
internal interface IConfigurationBackedSecretSource
{
    /// <summary>The root this source reads its values from.</summary>
    IConfiguration Configuration { get; }

    /// <summary>
    /// The completeness hold over that root: registries ask it before rebinding and this
    /// source asks it before capturing, so a failed file load freezes both the registries
    /// and the snapshot until it loads cleanly again.
    /// </summary>
    ConfigurationCompleteness Completeness { get; }

    /// <summary>
    /// Re-captures the root's current secret values as the new resolved snapshot, paired
    /// with the root's reload token. The source calls it in its own reload callback and on
    /// a read that finds the pairing token fired. A reload that fails to parse fires no
    /// token, so a failed load advances nothing and the previous registry keeps the secrets
    /// it resolves.
    /// </summary>
    void CaptureConfigurationValues();
}

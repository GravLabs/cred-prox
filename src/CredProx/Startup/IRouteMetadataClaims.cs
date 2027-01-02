using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// The route metadata keys a package or feature owns. Every add-on and the core register
/// the <c>CredProx.*</c> route metadata keys they claim; the startup gate and the reload
/// validator find the keys under the <c>CredProx.</c> prefix that nothing claims and, by
/// default, warn about each one at startup and on every reload. Opt in to refusal with
/// <c>CredProx:RouteMetadata:UnknownKeys</c> = <c>Refuse</c>. Keys outside the
/// <c>CredProx.</c> prefix belong to YARP or the host and are never touched.
/// </summary>
[Experimental("CREDPROX001")]
public interface IRouteMetadataClaims
{
    /// <summary>The exact <c>CredProx.*</c> route metadata keys this registration claims.</summary>
    IReadOnlySet<string> ClaimedKeys { get; }
}
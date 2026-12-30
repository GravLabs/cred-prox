using System.Diagnostics.CodeAnalysis;
using System.Security.Claims;

namespace CredProx;

/// <summary>
/// The validated-principal-to-caller mapping layer of caller-token authentication
/// after the stock JWT bearer handler has checked signature, issuer
/// audience and expiry, this decides <em>which configured caller</em> a token
/// belongs to — or none. Swapping the scheme for another handler (multi-tenant
/// Entra, introspection) changes nothing above this interface; swapping this
/// mapping (a different claim layout, a different caller directory) changes
/// nothing below validation.
/// </summary>
[Experimental("CREDPROX001")]
public interface ICallerTokenMapper
{
    /// <summary>
    /// Maps an authenticated token principal to a caller, or returns
    /// <see langword="null"/> when the token names no configured caller. A
    /// <see langword="null"/> result is a failed caller authentication (401) even
    /// for a cryptographically valid token — validity is not authorization.
    /// </summary>
    /// <param name="principal">The principal produced by the caller-token scheme.</param>
    CallerTokenMapping? MapToken(ClaimsPrincipal principal);
}

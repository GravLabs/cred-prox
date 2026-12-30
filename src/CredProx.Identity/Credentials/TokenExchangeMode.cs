using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// The <c>TokenExchange</c> wire shape: the RFC 8693 generic exchange. The mode only
/// sets the grant URN and the assertion parameter name; every other parameter stays
/// configurable. Microsoft's Entra on-behalf-of profile was removed
/// a config still naming the removed
/// mode fails binding at startup — it never degrades to a silent RFC 8693 exchange.
/// A single-member enum on purpose: the wire shape stays an option knob here, so a future
/// shape adds a member instead of reshaping the options type.
/// </summary>
[Experimental("CREDPROX001")]
public enum TokenExchangeMode
{
    /// <summary>
    /// RFC 8693: <c>grant_type=urn:ietf:params:oauth:grant-type:token-exchange</c>, the
    /// inbound token sent as <c>subject_token</c> with <c>subject_token_type</c>.
    /// </summary>
    Rfc8693,
}

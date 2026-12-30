using System.Diagnostics.CodeAnalysis;

namespace CredProx.Abstractions;

/// <summary>
/// The result of a successful key lookup: who the key belongs to. Deliberately carries no
/// key material and no hash — a store leak cannot reveal credentials.
/// </summary>
/// <param name="Identity">The authenticated caller and key.</param>
[Experimental("CREDPROX001")]
public sealed record CallerKeyMatch(CallerIdentity Identity);

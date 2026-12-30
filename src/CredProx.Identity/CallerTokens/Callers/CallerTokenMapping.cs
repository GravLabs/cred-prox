using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;

namespace CredProx;

/// <summary>
/// What a mapped caller token grants: the caller identity to publish (its key id
/// names the token id, never token material) and the scopes the token carries.
/// Scopes only ever <em>narrow</em> what the caller may do — they never widen its
/// operation rules, and on the caller-token path an empty set admits nothing: a
/// token gets exactly the operations its roles name.
/// </summary>
/// <param name="Identity">The caller identity the token authenticates.</param>
/// <param name="Scopes">The token's scopes; never <see langword="null"/>, empty when the token carries none.</param>
[Experimental("CREDPROX001")]
public sealed record CallerTokenMapping(CallerIdentity Identity, IReadOnlySet<string> Scopes);

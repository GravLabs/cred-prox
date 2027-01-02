using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;

namespace CredProx;

/// <summary>
/// Options for the <c>KeyPool</c> credential type: several API keys for one vendor,
/// attached under one header name like <see cref="StaticKeyOptions"/>, rotated round robin
/// over the healthy keys. A key the vendor answers <c>429</c> for cools down for the
/// response's <c>Retry-After</c>, or <see cref="CooldownSeconds"/> when the response
/// carries none; later requests skip cooled keys, and when every key is cooling the caller
/// answers <c>429</c> with the shortest remaining <c>Retry-After</c> and no vendor call is
/// made. Keys are named by their position in the pool, never by value.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class KeyPoolOptions : IHasAttachment
{
    /// <summary>
    /// The keys, each a <c>secret:</c> reference or a literal. At least one required.
    /// </summary>
    public List<string> Secrets { get; set; } = [];

    /// <summary>Attach as a header or query parameter. Default <see cref="CredentialLocation.Header"/>.</summary>
    public CredentialLocation Location { get; set; } = CredentialLocation.Header;

    /// <summary>The header or query parameter name. Required.</summary>
    public string? Name { get; set; }

    /// <summary>
    /// Literal prefix written before the key inside the header/parameter (for example
    /// <c>"Bearer "</c>); default attaches the raw key.
    /// </summary>
    public string? Prefix { get; set; }

    /// <summary>
    /// The cooldown applied when the vendor answers <c>429</c> without a usable
    /// <c>Retry-After</c>. Default 30 seconds; must be positive.
    /// </summary>
    public int CooldownSeconds { get; set; } = 30;

    /// <inheritdoc />
    CredentialLocation IHasAttachment.Location => Location;

    /// <inheritdoc />
    string IHasAttachment.Name => Name ?? throw new InvalidOperationException("KeyPool requires a Name.");

    /// <inheritdoc />
    string? IHasAttachment.Prefix => Prefix;
}
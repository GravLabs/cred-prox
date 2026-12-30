using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// The credential-side <c>Partition</c> block:
/// <c>{ "From": "header:X-API-Env", "Allowed": ["uat", "app"] }</c>. A credential that
/// declares it gates <em>every</em> use of the partition value — the token-endpoint
/// template, secret-name expansion and the token-cache key all run only after the value
/// passed the allow-list.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class PartitionConfigOptions
{
    /// <summary>
    /// Where the partition comes from, in spec form (<c>header:X-API-Env</c>). Required
    /// when the block is present.
    /// </summary>
    public string? From { get; set; }

    /// <summary>
    /// The exact partition values admitted (ordinal match). Required non-empty when the
    /// block is present — a partition block without an allow-list would gate nothing.
    /// </summary>
    public List<string> Allowed { get; set; } = [];
}

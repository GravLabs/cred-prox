using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Options bound from the <c>CredProx</c> section root.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CredProxCoreOptions
{
    /// <summary>
    /// The most measured request bytes in flight across the instance.
    /// The per-stream cap bounds one body; this bounds the concurrent ones. The
    /// default 256 MiB is far above what a single host measures at once today
    /// (per-stream caps are megabytes); 0 disables the bound.
    /// </summary>
    public long MaxAggregateBodyBytes { get; set; } = 256L * 1024 * 1024;

    /// <summary>
    /// The inbound caller-key header. Always stripped from the outbound request before
    /// forwarding, whatever the route; <see cref="Abstractions.Stage.ShapeHeaders"/>
    /// hygiene. Set empty to disable stripping.
    /// </summary>
    public string InboundKeyHeader { get; set; } = "X-API-Key";
}

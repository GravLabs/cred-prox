using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Implemented by credential options that declare a <c>Partition</c> block
/// (see <see cref="PartitionConfigOptions"/>). The binder resolves and validates the
/// block at startup and stores the bound source on the
/// <see cref="CredentialBinding"/>.
/// </summary>
[Experimental("CREDPROX001")]
public interface IHasPartitionConfig
{
    /// <summary>The declared partition block, or <see langword="null"/> when unpartitioned.</summary>
    PartitionConfigOptions? Partition { get; }
}

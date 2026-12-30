using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// One <c>CredProx:Destinations:&lt;name&gt;</c> entry, bound at startup:
/// the address template, the bound partition
/// source with its allow-list, and whether the partition header is stripped before
/// forwarding.
/// </summary>
[Experimental("CREDPROX001")]
internal sealed class DestinationEntry
{
    internal DestinationEntry(string name, DestinationDefinition definition, PartitionSourceBinding? partition)
    {
        Name = name;
        Definition = definition;
        Partition = partition;
    }

    /// <summary>The destination name from configuration.</summary>
    public string Name { get; }

    /// <summary>The configured definition.</summary>
    public DestinationDefinition Definition { get; }

    /// <summary>The bound partition source, or <see langword="null"/> for a static destination.</summary>
    public PartitionSourceBinding? Partition { get; }

    /// <summary>
    /// Expands the address template for an <em>already admitted</em> partition value.
    /// Callers must resolve through <see cref="Partition"/> first — this method performs
    /// no validation of its own.
    /// </summary>
    /// <param name="partition">The partition value that passed the allow-list.</param>
    /// <returns>The outbound destination prefix.</returns>
    public string ResolvePrefix(string partition)
    {
        ArgumentNullException.ThrowIfNull(partition);

        return Definition.Template!.Replace("{partition}", partition, StringComparison.Ordinal);
    }
}

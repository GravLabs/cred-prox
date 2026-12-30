using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;

namespace CredProx;

/// <summary>The <see cref="IPartitionSourceFactory"/> for the <c>header:</c> scheme.</summary>
[Experimental("CREDPROX001")]
public sealed class HeaderPartitionSourceFactory : IPartitionSourceFactory
{
    /// <inheritdoc />
    public string Scheme => "header";

    /// <inheritdoc />
    public IPartitionSource CreateSource(string argument)
    {
        ArgumentException.ThrowIfNullOrEmpty(argument);
        return new HeaderPartitionSource(argument);
    }
}

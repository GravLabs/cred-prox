using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;

namespace CredProx;

/// <summary>The <see cref="IPartitionSourceFactory"/> for the <c>caller:</c> scheme.</summary>
[Experimental("CREDPROX001")]
public sealed class CallerPartitionSourceFactory : IPartitionSourceFactory
{
    /// <inheritdoc />
    public string Scheme => "caller";

    /// <inheritdoc />
    public IPartitionSource CreateSource(string argument)
    {
        if (!string.IsNullOrEmpty(argument))
        {
            throw new ArgumentException(
                "The 'caller:' partition source takes no argument; the partition is the authenticated caller id.",
                nameof(argument));
        }

        return new CallerPartitionSource();
    }
}

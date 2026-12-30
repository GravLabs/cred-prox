using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;

namespace CredProx;

/// <summary>
/// The built-in <c>caller:</c> partition source:
/// the partition is the authenticated caller's id, so one credential serves every caller
/// with each caller mapped — through the allow-list and the <c>{partition}</c> templates —
/// to its own vendor account. An unauthenticated request (or an anonymous route) has no
/// partition and is rejected like any unmapped value.
/// </summary>
/// <remarks>
/// The partition comes only from the <see cref="CallerIdentity"/> feature the caller stage
/// publishes after its registry check. A <c>credprox.caller</c> claim that host
/// authentication put on <see cref="HttpContext.User"/> is not read: on a route CredProx did
/// not authenticate, that claim would select a configured caller's vendor account.
/// Rejection is <see cref="PartitionRejection.Forbidden"/>: the caller did not request a
/// bad value — their identity simply has no mapping — so the answer is
/// <c>403 credprox.operation_not_allowed</c>, not <c>400</c>.
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class CallerPartitionSource : IPartitionSource
{
    /// <inheritdoc />
    public PartitionRejection Rejection => PartitionRejection.Forbidden;

    /// <inheritdoc />
    public ValueTask<string?> GetPartitionAsync(HttpContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(context);

        return new(context.Features.Get<CallerIdentity>()?.CallerId);
    }
}

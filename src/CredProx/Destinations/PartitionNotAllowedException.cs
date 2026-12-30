using System.Diagnostics.CodeAnalysis;
using CredProx.Abstractions;
using Microsoft.AspNetCore.Http;

namespace CredProx;

/// <summary>
/// Thrown when a request's partition value is missing or not in the configured allow-list.
/// The request pipeline turns it into the rejection the source declares, without
/// forwarding: <c>400 credprox.partition_not_allowed</c> for a requested value that was
/// refused (the default), <c>403 credprox.operation_not_allowed</c> for a value derived
/// from the caller's identity that has no mapping (the <c>caller:</c> source). The message
/// never contains the rejected value.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class PartitionNotAllowedException : Exception
{
    /// <summary>Creates the exception for one partition source description.</summary>
    /// <param name="sourceDescription">What the partition was read from, for error text; never a secret.</param>
    /// <param name="rejection">How the source's rejections answer the caller.</param>
    public PartitionNotAllowedException(
        string sourceDescription, PartitionRejection rejection = PartitionRejection.BadRequest)
        : base($"The request's partition value is missing or not allowed ({sourceDescription}).")
    {
        var forbidden = rejection == PartitionRejection.Forbidden;
        StatusCode = forbidden ? StatusCodes.Status403Forbidden : StatusCodes.Status400BadRequest;
        Code = forbidden ? ProblemCodes.OperationNotAllowed : ProblemCodes.PartitionNotAllowed;
        Title = forbidden
            ? "The caller is not allowed this operation."
            : "The requested partition is not allowed.";
    }

    /// <summary>The HTTP status the pipeline answers with.</summary>
    public int StatusCode { get; }

    /// <summary>The <c>credprox.*</c> error code.</summary>
    public string Code { get; }

    /// <summary>The static, caller-safe problem title.</summary>
    public string Title { get; }
}

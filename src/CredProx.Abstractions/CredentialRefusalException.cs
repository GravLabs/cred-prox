using System.Diagnostics.CodeAnalysis;

namespace CredProx.Abstractions;

/// <summary>
/// Thrown by a credential provider that refuses a request without a vendor call: the
/// provider knows the request must not go out (a cooled key pool, a budget, a policy) and
/// answers itself. The core turns this into the problem response the exception names —
/// status, <c>credprox.*</c> problem code, title and optional <c>Retry-After</c> — and does
/// not forward the request.
/// </summary>
/// <remarks>
/// <para>
/// What a plugin sends is validated, never trusted: the status must be 4xx or 5xx and the
/// problem code must start with <c>credprox.</c> and match the shipped code shape. Anything
/// else falls back to the generic <c>502 credprox.credential_unavailable</c>, so a plugin
/// cannot forge an arbitrary response.
/// </para>
/// <para>
/// The title is static, caller-safe text; never a secret value or a request value.
/// </para>
/// </remarks>
[Experimental("CREDPROX001")]
public sealed class CredentialRefusalException : InvalidOperationException
{
    /// <summary>
    /// Creates the refusal: the status and problem code the caller receives, the static
    /// title, and the optional <c>Retry-After</c> window.
    /// </summary>
    /// <param name="statusCode">
    /// The HTTP status; 4xx or 5xx. Anything else falls back to 502 at the attach step.
    /// </param>
    /// <param name="problemCode">
    /// The <c>credprox.*</c> problem code; must match the shipped code shape or fall back
    /// to <c>credprox.credential_unavailable</c>.
    /// </param>
    /// <param name="title">A static, caller-safe description; never a request or secret value.</param>
    /// <param name="retryAfter">
    /// The optional <c>Retry-After</c> window carried into the problem response.
    /// </param>
    public CredentialRefusalException(int statusCode, string problemCode, string title, TimeSpan? retryAfter = null)
        : base(title)
    {
        ArgumentException.ThrowIfNullOrEmpty(problemCode);
        ArgumentException.ThrowIfNullOrEmpty(title);
        StatusCode = statusCode;
        ProblemCode = problemCode;
        Title = title;
        RetryAfter = retryAfter;
    }

    /// <summary>The HTTP status the caller receives when the value passes validation.</summary>
    public int StatusCode { get; }

    /// <summary>The <c>credprox.*</c> problem code the caller receives when it passes validation.</summary>
    public string ProblemCode { get; }

    /// <summary>The static, caller-safe title.</summary>
    public string Title { get; }

    /// <summary>The optional <c>Retry-After</c> window; <see langword="null"/> to omit the header.</summary>
    public TimeSpan? RetryAfter { get; }
}
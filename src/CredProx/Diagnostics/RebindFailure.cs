using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Describes a refused registry rebind for the operator log, as much as is safe to say.
/// Configuration validation failures and CredProx's own exceptions carry names and
/// references only (never values), so their text is logged: it is the reason the operator
/// needs. Any other exception (a host's secret source, IO, the BCL) can carry values in its
/// message, so only its type is logged.
/// </summary>
internal static class RebindFailure
{
    // The shipped CredProx assemblies. Matched by exact name so a test or host assembly
    // whose name merely starts with "CredProx" is still treated as foreign.
    private static readonly HashSet<string> OwnAssemblies = new(StringComparer.Ordinal)
    {
        "CredProx",
        "CredProx.Abstractions",
        "CredProx.Azure",
        "CredProx.Identity",
        "CredProx.Operations",
        "CredProx.Testing",
    };

    /// <summary>
    /// The log text for <paramref name="exception"/>: its type, followed by its message (for
    /// a validation failure, the failures joined) when that message is known to be value-free.
    /// </summary>
    internal static string Describe(Exception exception)
    {
        var type = exception.GetType();
        if (exception is OptionsValidationException validation)
        {
            var failures = validation.Failures.Any() ? string.Join("; ", validation.Failures) : validation.Message;
            return $"{type.Name}: {failures}";
        }

        return OwnAssemblies.Contains(type.Assembly.GetName().Name ?? string.Empty)
            ? $"{type.Name}: {exception.Message}"
            : type.Name;
    }
}

using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Reflection;

namespace CredProx;

/// <summary>
/// The <c>CredProx.AI</c> package's own meter and activity source. The meter is named
/// <c>CredProx</c> like the core's — listeners aggregate by name, so one listener sees
/// every CredProx instrument — but it is created here, by the package, on the package's
/// own assembly version: the package builds on the public surface only (ADR-0012) and
/// never reaches into the core's or Operations' diagnostics. The instrument names are the
/// core's names for the shared ones and the package's own for the rest; a MeterListener
/// sees them exactly as before.
/// </summary>
internal static class CredProxAiDiagnostics
{
    private static readonly string Version = ResolveVersion();

    private static string ResolveVersion()
    {
        var information = typeof(CredProxAiDiagnostics).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (string.IsNullOrEmpty(information))
        {
            return typeof(CredProxAiDiagnostics).Assembly.GetName().Version?.ToString() ?? "0.0.0";
        }

        var plus = information.IndexOf('+', StringComparison.Ordinal);
        return plus >= 0 ? information[..plus] : information;
    }

    public static readonly Meter Meter = new("CredProx", Version);

    /// <summary>
    /// Token reports refused by the built-in readers; tag <c>credprox.reason</c> (fixed
    /// values only). The package's own counter under the shared name: listeners see one
    /// instrument per name across the meter.
    /// </summary>
    public static readonly Counter<long> RejectedReports = Meter.CreateCounter<long>(
        "credprox.usage.rejected_reports",
        unit: "{report}",
        description: "Token report fields refused because the value exceeded CredProx:Metering:MaxReportedTokensPerField (opted-in routes only); a refused report is never metered, never clamped. Tag credprox.reason carries fixed values (above_ceiling).");
}
using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// The latest health-probe round, swapped atomically by the probe loop and read by the
/// ASP.NET Core health check. Readers never see a torn round.
/// </summary>
[Experimental("CREDPROX001")]
internal sealed class CredentialHealthSnapshot
{
    private volatile HealthProbeResult[] _results = [];

    /// <summary>The latest round's per-probe results (empty before the first round).</summary>
    public HealthProbeResult[] Results => _results;

    /// <summary>Replaces the whole round.</summary>
    /// <param name="results">The completed round's results.</param>
    public void Update(IEnumerable<HealthProbeResult> results)
    {
        ArgumentNullException.ThrowIfNull(results);
        _results = [.. results];
    }
}

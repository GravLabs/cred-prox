using System.Diagnostics.CodeAnalysis;

namespace CredProx;

/// <summary>
/// Credential-health options bound from <c>CredProx:Health</c>.
/// </summary>
[Experimental("CREDPROX001")]
public sealed class CredProxHealthOptions
{
    private TimeSpan _probeInterval = TimeSpan.FromMinutes(5);
    private int _certWarningDays = 30;
    private TimeSpan _probeTimeout = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Whether credential health monitoring is registered at all. With
    /// <see langword="false"/> neither the background probe loop nor the <c>credprox</c>
    /// health check is registered; the options, built-in probes and snapshot
    /// remain resolvable. Default <see langword="true"/>.
    /// </summary>
    public bool Enabled { get; set; } = true;

    /// <summary>
    /// How often the probes run. Default 5 minutes; must be positive and at most 49 days. The first round
    /// runs at startup, so health is meaningful before the first interval elapses.
    /// </summary>
    public TimeSpan ProbeInterval
    {
        get => _probeInterval;
        set
        {
            if (value <= TimeSpan.Zero)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "The health probe interval must be positive.");
            }

            if (value > OperationsTimerLimit.MaxSpan)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "The health probe interval must be at most 49 days.");
            }

            _probeInterval = value;
        }
    }

    /// <summary>
    /// How long one probe may run before its round counts it <c>Unhealthy</c> ("the probe
    /// timed out") and moves on, so a hanging credential source cannot freeze the health
    /// snapshot. The probe's cancellation token is cancelled at the same moment. Default
    /// 10 seconds; must be positive and at most 49 days.
    /// </summary>
    public TimeSpan ProbeTimeout
    {
        get => _probeTimeout;
        set
        {
            if (value <= TimeSpan.Zero || value > OperationsTimerLimit.MaxSpan)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(value), "The health probe timeout must be positive and at most 49 days.");
            }

            _probeTimeout = value;
        }
    }

    /// <summary>
    /// How far before expiry a client certificate turns health <c>Degraded</c> and logs
    /// the warning. Default 30 days; must not be negative. A certificate that has already
    /// expired is <c>Unhealthy</c> regardless.
    /// </summary>
    public int CertWarningDays
    {
        get => _certWarningDays;
        set
        {
            if (value < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(value), "The certificate warning window cannot be negative.");
            }

            _certWarningDays = value;
        }
    }
}

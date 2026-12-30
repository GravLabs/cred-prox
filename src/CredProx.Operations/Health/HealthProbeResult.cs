namespace CredProx;

/// <summary>One probe's outcome from the latest completed round.</summary>
/// <param name="Name">The probe name.</param>
/// <param name="Severity">0 healthy, 1 degraded, 2 unhealthy.</param>
/// <param name="Description">The failure description; <see langword="null"/> when healthy.</param>
/// <param name="CheckedAt">When the round ran.</param>
internal sealed record HealthProbeResult(string Name, int Severity, string? Description, DateTimeOffset CheckedAt);

namespace CredProx;

/// <summary>
/// The key pool's counters on the shared CredProx meter. Tags are bounded: the position
/// is the key's index in the pool (never its value), the credential name comes from
/// configuration. Cooldowns and skips are the trend lines; exhausted is the rare
/// every-key-cooling answer.
/// </summary>
internal sealed class KeyPoolDiagnostics
{
    internal static readonly System.Diagnostics.Metrics.Counter<long> Cooldowns =
        CredProxAiDiagnostics.Meter.CreateCounter<long>(
            "credprox.ai.pool.cooldowns",
            unit: "{cooldowns}",
            description: "Pool keys cooled after a vendor 429, by credential and position.");

    internal static readonly System.Diagnostics.Metrics.Counter<long> Skipped =
        CredProxAiDiagnostics.Meter.CreateCounter<long>(
            "credprox.ai.pool.skipped",
            unit: "{skips}",
            description: "Requests that skipped a cooled pool key, by credential and position.");

    internal static readonly System.Diagnostics.Metrics.Counter<long> Exhausted =
        CredProxAiDiagnostics.Meter.CreateCounter<long>(
            "credprox.ai.pool.exhausted",
            unit: "{exhausted}",
            description: "Requests answered 429 because every pool key was cooling.");

    // Every recorder guards on the instrument's Enabled and carries its tags in a
    // stack-only TagList: unobserved, nothing heap-allocates.
    internal static void RecordCooldown(string credential, int position)
    {
        if (!Cooldowns.Enabled)
        {
            return;
        }

        Cooldowns.Add(
            1,
            new KeyValuePair<string, object?>(AiMeteringTags.CredentialTag, credential),
            new KeyValuePair<string, object?>("credprox.position", position));
    }

    internal static void RecordSkip(string credential, int position)
    {
        if (!Skipped.Enabled)
        {
            return;
        }

        Skipped.Add(
            1,
            new KeyValuePair<string, object?>(AiMeteringTags.CredentialTag, credential),
            new KeyValuePair<string, object?>("credprox.position", position));
    }

    internal static void RecordExhausted(string credential)
    {
        if (!Exhausted.Enabled)
        {
            return;
        }

        Exhausted.Add(1, new KeyValuePair<string, object?>(AiMeteringTags.CredentialTag, credential));
    }
}
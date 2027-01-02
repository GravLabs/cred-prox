namespace CredProx;

/// <summary>
/// The model allow-list's counters on the shared CredProx meter. One counter for
/// refusals by reason: the reason tag is a fixed bucket (never the model name, never the
/// body) and the caller tag is bounded by the configured caller list, collapsing to
/// <c>anonymous</c> exactly as the core's caller-tagged counters do.
/// </summary>
internal sealed class CredProxAiModelsDiagnostics
{
    internal static readonly System.Diagnostics.Metrics.Counter<long> ModelRejections =
        CredProxAiDiagnostics.Meter.CreateCounter<long>(
            "credprox.ai.model_rejections",
            unit: "{rejections}",
            description: "Requests refused by the per-caller model allow-list, by reason.");

    internal static void RecordModelRejection(string reason, string callerId) =>
        ModelRejections.Add(
            1,
            new KeyValuePair<string, object?>(AiMeteringTags.RejectedReasonTag, reason),
            new KeyValuePair<string, object?>(
                AiMeteringTags.CallerTag,
                callerId.Length == 0 ? AiMeteringTags.AnonymousCaller : callerId));
}
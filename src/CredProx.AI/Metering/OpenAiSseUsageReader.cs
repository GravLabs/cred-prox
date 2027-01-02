using System.Text.Json;

namespace CredProx;

/// <summary>
/// OpenAI streaming (SSE) reader: takes token counts only from the usage-only event, the
/// one event whose <c>choices</c> is the empty array while a <c>usage</c> object is
/// present. That is the measured shape: with <c>stream_options.include_usage</c> set by
/// the caller, exactly one such event arrives after the finish_reason event and before
/// <c>[DONE]</c>; without it no event matches and the response is unmetered (CredProx never
/// rewrites the caller's request to add it). Content events carry a non-empty
/// <c>choices</c> and no usage; the <c>[DONE]</c> line is not JSON. Neither is trusted.
/// If a server sent more than one usage event, the last positive value stands. The
/// framing is <see cref="SseUsageReader"/>'s.
/// </summary>
internal sealed class OpenAiSseUsageReader(CredProxMeteringOptions? options = null) : SseUsageReader(options)
{
    public override string Format => "openai";

    protected override string InputTokensProperty => "prompt_tokens";

    protected override string OutputTokensProperty => "completion_tokens";

    protected override bool TryGetTrustedUsage(JsonElement root, out JsonElement usage)
    {
        // Only the documented usage-only event is trusted: `choices` present as the EMPTY
        // array together with a top-level `usage` object. A content event's non-empty
        // choices, or a usage field on any event that still carries a choice, is not the
        // provider's report and is ignored, the same stance the Anthropic SSE reader takes
        // by gating on event type.
        usage = default;
        return root.ValueKind == JsonValueKind.Object
            && root.TryGetProperty("choices", out var choices)
            && choices.ValueKind == JsonValueKind.Array
            && choices.GetArrayLength() == 0
            && root.TryGetProperty("usage", out usage);
    }
}

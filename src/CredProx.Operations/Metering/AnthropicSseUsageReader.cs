using System.Text.Json;

namespace CredProx;

/// <summary>
/// Anthropic streaming (SSE) reader: takes token counts from the usage objects the
/// provider itself reports. <c>message_start</c> carries the input usage,
/// <c>message_delta</c> carries the running output usage (values are cumulative, so the
/// last one seen stands). Output tokens come only from <c>message_delta</c>: the
/// <c>output_tokens</c> on <c>message_start</c> is a placeholder (usually 1), so a stream
/// that ends or passes the parse window before any <c>message_delta</c> leaves output
/// unmetered instead of recording the placeholder. The framing is
/// <see cref="SseUsageReader"/>'s.
/// </summary>
internal sealed class AnthropicSseUsageReader(CredProxMeteringOptions? options = null) : SseUsageReader(options)
{
    public override string Format => "anthropic";

    protected override string InputTokensProperty => "input_tokens";

    protected override string OutputTokensProperty => "output_tokens";

    protected override bool TryGetTrustedUsage(JsonElement root, out JsonElement usage)
    {
        // Only the documented shape is trusted: usage is top-level on message_delta and
        // nested under "message" on message_start. A "usage" object anywhere else (a tool
        // result, a nested content block, an unrelated event type) is not the provider's
        // report and is ignored, the same stance the JSON reader takes by gating on root
        // depth.
        usage = default;
        if (root.ValueKind != JsonValueKind.Object
            || !root.TryGetProperty("type", out var type)
            || type.ValueKind != JsonValueKind.String)
        {
            return false;
        }

        if (type.ValueEquals("message_delta"u8))
        {
            return root.TryGetProperty("usage", out usage);
        }

        if (type.ValueEquals("message_start"u8))
        {
            return root.TryGetProperty("message", out var message)
                && message.ValueKind == JsonValueKind.Object
                && message.TryGetProperty("usage", out usage);
        }

        return false; // any other event type carries no usage the proxy may trust
    }

    // TryGetTrustedUsage has already accepted the event, so its type is a string here.
    protected override bool ReportsOutputTokens(JsonElement root) =>
        root.GetProperty("type").ValueEquals("message_delta"u8);
}

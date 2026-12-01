namespace CredProx;

/// <summary>
/// Anthropic non-streaming reader (M50): picks the root <c>usage</c> object out of a JSON
/// response as its bytes arrive. Since 0.16.0 this reader IS the walk — it merges the
/// single-pass <see cref="UsageJsonWalker"/> (M56 F-2: the response is never buffered for
/// the caller, cost is linear in bytes no matter where the upstream cuts the stream; once
/// <c>usage</c> has closed, parsing stops while the bytes keep flowing; a response that
/// never reports <c>usage</c> stays unmetered; JSON malformed past its last complete token
/// ends the attempt: unmetered, never guessed) instead of owning one as a field. The merge
/// is allocation, not behaviour: every JSON route constructs ALL registered readers per
/// response, so the reader that observes the bytes pays for exactly one object where it
/// paid for two. Cache-accounting fields the provider reports inside <c>usage</c>
/// (<c>cache_read_input_tokens</c>, <c>cache_creation_input_tokens</c>) are part of the
/// provider's input accounting but are not metered as separate instruments in M50.
/// </summary>
internal sealed class AnthropicJsonUsageReader(CredProxMeteringOptions? options = null)
    : UsageJsonWalker(InputName, OutputName, options), IUsageReader
{
    // Static field names: the walk needs them at construction and nothing per-response
    // may allocate beyond the single merged object.
    private static readonly byte[] InputName = "input_tokens"u8.ToArray();
    private static readonly byte[] OutputName = "output_tokens"u8.ToArray();

    public string Format => "anthropic";

    public bool CanRead(string? mediaType) =>
        mediaType is not null
        && (mediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase)
            || mediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase));
}

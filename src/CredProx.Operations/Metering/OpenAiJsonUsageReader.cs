namespace CredProx;

/// <summary>
/// OpenAI non-streaming reader (M54, ADR-0009): picks the root <c>usage</c> object out of a
/// JSON response as its bytes arrive, reading <c>prompt_tokens</c> as the input count and
/// <c>completion_tokens</c> as the output count. The detail nesting
/// (<c>completion_tokens_details.reasoning_tokens</c>, <c>prompt_tokens_details.cached_tokens</c>)
/// is deliberately not read: an OpenAI-format provider already counts reasoning tokens
/// inside <c>completion_tokens</c> (measured on a Foundry Local CPU server), so adding the
/// detail would double-count it; detail objects sit deeper than the walked field depth and
/// report nothing. The walk itself is the Anthropic JSON reader's discipline exactly — both
/// delegate to <see cref="UsageJsonWalker"/> (M56 F-2, single-pass): the response is never
/// buffered for the caller, cost is linear in bytes no matter where the upstream cuts the
/// stream, once <c>usage</c> has closed parsing stops while the bytes keep flowing, a
/// response that never reports <c>usage</c> stays unmetered, and JSON malformed past its
/// last complete token ends the attempt: unmetered, never guessed. Since 0.16.0 the
/// walker is built at the first observed chunk, not at construction: a route that picks
/// a different reader still constructs this one, and that construction must not pay for
/// a walk it will never run (the Anthropic reader merged with the walk instead).
/// </summary>
internal sealed class OpenAiJsonUsageReader(CredProxMeteringOptions? options = null) : IUsageReader
{
    // Static so construction — which runs per response just to probe selection — allocates
    // nothing but the walker's lazy state.
    private static readonly byte[] InputName = "prompt_tokens"u8.ToArray();
    private static readonly byte[] OutputName = "completion_tokens"u8.ToArray();

    // Built at the first Observe: a response this reader never observes must not pay
    // for the walk's fields at all (0.16.0 allocation gate; the readers are transient
    // per response and every JSON route constructs them all).
    private UsageJsonWalker? _walker;

    public long? InputTokens => _walker?.InputTokens;

    public long? OutputTokens => _walker?.OutputTokens;

    public int RejectedReportedFields => _walker?.RejectedReportedFields ?? 0;

    // Internal seam for the chunk-size cost cell (deterministic work count, not wall time).
    internal long BytesScanned => _walker?.BytesScanned ?? 0;

    public string Format => "openai";

    public bool CanRead(string? mediaType) =>
        mediaType is not null
        && (mediaType.Equals("application/json", StringComparison.OrdinalIgnoreCase)
            || mediaType.EndsWith("+json", StringComparison.OrdinalIgnoreCase));

    public void Observe(ReadOnlySpan<byte> utf8Chunk, bool endOfStream) =>
        (_walker ??= new UsageJsonWalker(InputName, OutputName, options)).Observe(utf8Chunk, endOfStream);
}

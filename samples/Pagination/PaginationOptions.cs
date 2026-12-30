/// <summary>
/// The caps the pagination feature enforces, bound from the <c>Pagination</c> section.
/// A walk that would exceed either cap ends in a 502 problem response, never a
/// partial result.
/// </summary>
public sealed class PaginationOptions
{
    /// <summary>The configuration section the options bind from.</summary>
    public const string SectionName = "Pagination";

    /// <summary>The route or cluster metadata key that opts a route in (value <c>true</c>).</summary>
    public const string MetadataKey = "Pagination.Follow";

    /// <summary>The most pages one caller request may fetch, the first page included.</summary>
    public int MaxPages { get; set; } = 10;

    /// <summary>The most body bytes the pages together may carry before merging.</summary>
    public long MaxBytes { get; set; } = 1024 * 1024;

    /// <summary>The top-level JSON array each page carries and the merged response returns.</summary>
    public string ItemsProperty { get; set; } = "items";
}

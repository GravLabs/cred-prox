namespace CredProx;

/// <summary>
/// The <c>CredProx:RouteMetadata</c> section: what the startup gate and the reload
/// validator do with route metadata keys under the <c>CredProx.</c> prefix that no
/// registered feature claims. <c>Warn</c> (the default) logs one warning per unclaimed
/// key at startup and on every reload; <c>Refuse</c> fails startup and refuses a reload
/// that introduces one, the previous configuration keeping serving.
/// </summary>
public sealed class RouteMetadataOptions
{
    /// <summary><c>Warn</c> (default) or <c>Refuse</c>.</summary>
    public string UnknownKeys { get; set; } = "Warn";
}
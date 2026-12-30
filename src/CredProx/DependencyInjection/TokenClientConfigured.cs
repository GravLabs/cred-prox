namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Marker: the shared <c>credprox-token</c> named client is configured; a second
/// pass must not stack a second primary-handler chain onto the same client.</summary>
internal sealed class TokenClientConfigured;

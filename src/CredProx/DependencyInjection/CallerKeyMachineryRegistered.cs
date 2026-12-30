namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Marker: the caller-key machinery registered itself — either through this
/// assembly's entry scan or an explicit <c>AddCredProxCallerAuthentication</c>
/// call; whichever runs first wins, the second is a no-op.</summary>
internal sealed class CallerKeyMachineryRegistered;

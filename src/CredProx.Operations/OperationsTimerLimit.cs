namespace CredProx;

/// <summary>
/// The longest span a .NET timer, <see cref="CancellationTokenSource"/> delay or
/// <see cref="Task.Delay(TimeSpan)"/> accepts: <c>uint.MaxValue - 1</c> milliseconds, about
/// 49.7 days. A configured span past it throws where the timer is created, on every request
/// or tick, so options that feed a timer reject it when they are bound instead.
/// </summary>
internal static class OperationsTimerLimit
{
    internal static readonly TimeSpan MaxSpan = TimeSpan.FromMilliseconds(uint.MaxValue - 1);
}

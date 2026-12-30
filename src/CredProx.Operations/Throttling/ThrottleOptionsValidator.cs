using Microsoft.Extensions.Options;

namespace CredProx;

/// <summary>
/// Startup validation for <see cref="ThrottleOptions"/>: negative limits, non-positive
/// windows and windows too long for a timer are configuration mistakes and fail fast
/// rather than silently disabling a limit or failing every request.
/// </summary>
internal sealed class ThrottleOptionsValidator : IValidateOptions<ThrottleOptions>
{
    public ValidateOptionsResult Validate(string? name, ThrottleOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);

        List<string> failures = [];
        if (options.PermitsPerInterval < 0)
        {
            failures.Add("CredProx:Throttling:PermitsPerInterval must be >= 0 (0 disables the rate limit).");
        }

        if (options.MaxConcurrency < 0)
        {
            failures.Add("CredProx:Throttling:MaxConcurrency must be >= 0 (0 disables the concurrency limit).");
        }

        if (options.QueueLimit < 0)
        {
            failures.Add("CredProx:Throttling:QueueLimit must be >= 0.");
        }

        CheckSpan(failures, "CredProx:Throttling:Interval", options.Interval);

        CheckSpan(failures, "CredProx:Throttling:MaxQueueWait", options.MaxQueueWait);

        CheckSpan(failures, "CredProx:Throttling:MaxPause", options.MaxPause);

        if (options.MaxPauseWaiters < 0)
        {
            failures.Add("CredProx:Throttling:MaxPauseWaiters must be >= 0 (0 disables the pause-waiter bound).");
        }

        foreach (var (cluster, overrideOptions) in options.Clusters)
        {
            if (overrideOptions.PermitsPerInterval is < 0)
            {
                failures.Add($"CredProx:Throttling:Clusters:{cluster}:PermitsPerInterval must be >= 0.");
            }

            if (overrideOptions.MaxConcurrency is < 0)
            {
                failures.Add($"CredProx:Throttling:Clusters:{cluster}:MaxConcurrency must be >= 0.");
            }

            if (overrideOptions.QueueLimit is < 0)
            {
                failures.Add($"CredProx:Throttling:Clusters:{cluster}:QueueLimit must be >= 0.");
            }

            if (overrideOptions.Interval is { } interval)
            {
                CheckSpan(failures, $"CredProx:Throttling:Clusters:{cluster}:Interval", interval);
            }

            if (overrideOptions.MaxQueueWait is { } queueWait)
            {
                CheckSpan(failures, $"CredProx:Throttling:Clusters:{cluster}:MaxQueueWait", queueWait);
            }

            if (overrideOptions.MaxPause is { } maxPause)
            {
                CheckSpan(failures, $"CredProx:Throttling:Clusters:{cluster}:MaxPause", maxPause);
            }

            if (overrideOptions.MaxPauseWaiters is { } maxPauseWaiters && maxPauseWaiters < 0)
            {
                failures.Add($"CredProx:Throttling:Clusters:{cluster}:MaxPauseWaiters must be >= 0 (0 disables the pause-waiter bound).");
            }
        }

        return failures.Count == 0
            ? ValidateOptionsResult.Success
            : ValidateOptionsResult.Fail(failures);
    }

    // Each of these spans feeds a timer (the limiter window, the queue-wait cancellation,
    // the pause delay), and a timer refuses a span past OperationsTimerLimit.MaxSpan on
    // every request; refusing it here turns that into one startup error.
    private static void CheckSpan(List<string> failures, string path, TimeSpan value)
    {
        if (value <= TimeSpan.Zero)
        {
            failures.Add($"{path} must be positive.");
        }
        else if (value > OperationsTimerLimit.MaxSpan)
        {
            failures.Add($"{path} must be at most {OperationsTimerLimit.MaxSpan} (about 49.7 days, the longest span a .NET timer accepts).");
        }
    }
}

using Xunit;

namespace CredProx.Tests;

/// <summary>
/// mutation triage for <see cref="ThrottleOptionsValidator"/>: the zero-means-disabled
/// postures (0 permits, 0 concurrency) and the strictly-positive windows are the throttle
/// startup contract. Every bound pinned in both directions, top level and per cluster,
/// with the exact operator message.
/// </summary>
public sealed class ThrottleOptionsValidatorTests
{
    private static ThrottleOptionsValidator Validator() => new();

    private static void AssertAccepted(ThrottleOptions options) =>
        Assert.True(Validator().Validate(null, options).Succeeded);

    private static void AssertFailure(ThrottleOptions options, string expectedMessage)
    {
        var result = Validator().Validate(null, options);
        Assert.False(result.Succeeded);
        Assert.Equal(expectedMessage, Assert.Single(result.Failures!));
    }

    [Fact]
    public void Defaults_AreAccepted() => AssertAccepted(new ThrottleOptions());

    [Fact]
    public void NullOptions_Throws()
    {
        var ex = Assert.Throws<ArgumentNullException>(() => Validator().Validate(null, null!));

        Assert.Equal("options", ex.ParamName);
    }

    [Fact]
    public void PermitsPerInterval_Zero_IsAccepted() =>
        // 0 disables the rate limit — a supported posture, not nonsense.
        AssertAccepted(new ThrottleOptions { PermitsPerInterval = 0 });

    [Fact]
    public void PermitsPerInterval_Negative_Fails() =>
        AssertFailure(
            new ThrottleOptions { PermitsPerInterval = -1 },
            "CredProx:Throttling:PermitsPerInterval must be >= 0 (0 disables the rate limit).");

    [Fact]
    public void MaxConcurrency_Positive_IsAccepted() =>
        AssertAccepted(new ThrottleOptions { MaxConcurrency = 5 });

    [Fact]
    public void MaxConcurrency_Negative_Fails() =>
        AssertFailure(
            new ThrottleOptions { MaxConcurrency = -1 },
            "CredProx:Throttling:MaxConcurrency must be >= 0 (0 disables the concurrency limit).");

    [Fact]
    public void QueueLimit_Zero_IsAccepted() =>
        // 0 means 'no queueing': reject immediately, a supported posture.
        AssertAccepted(new ThrottleOptions { QueueLimit = 0 });

    [Fact]
    public void QueueLimit_Negative_Fails() =>
        AssertFailure(
            new ThrottleOptions { QueueLimit = -1 },
            "CredProx:Throttling:QueueLimit must be >= 0.");

    [Theory]
    [InlineData("00:00:00")]
    [InlineData("-00:00:01")]
    public void Interval_NotPositive_Fails(string value) =>
        AssertFailure(
            new ThrottleOptions { Interval = TimeSpan.Parse(value) },
            "CredProx:Throttling:Interval must be positive.");

    [Theory]
    [InlineData("00:00:00")]
    [InlineData("-00:00:01")]
    public void MaxQueueWait_NotPositive_Fails(string value) =>
        AssertFailure(
            new ThrottleOptions { MaxQueueWait = TimeSpan.Parse(value) },
            "CredProx:Throttling:MaxQueueWait must be positive.");

    [Theory]
    [InlineData("00:00:00")]
    [InlineData("-00:00:01")]
    public void MaxPause_NotPositive_Fails(string value) =>
        AssertFailure(
            new ThrottleOptions { MaxPause = TimeSpan.Parse(value) },
            "CredProx:Throttling:MaxPause must be positive.");

    // per-cluster overrides -----------------------------------------------------------

    [Fact]
    public void Cluster_AllNulls_Inherits_AndIsAccepted() =>
        AssertAccepted(new ThrottleOptions { Clusters = { ["c1"] = new() } });

    [Fact]
    public void Cluster_ZeroIntegersAndPositiveWindows_AreAccepted()
    {
        var options = new ThrottleOptions();
        options.Clusters["c1"] = new ThrottleClusterOptions
        {
            PermitsPerInterval = 0,
            MaxConcurrency = 0,
            QueueLimit = 0,
            Interval = TimeSpan.FromMilliseconds(1),
            MaxQueueWait = TimeSpan.FromMilliseconds(1),
            MaxPause = TimeSpan.FromMilliseconds(1),
        };

        AssertAccepted(options);
    }

    [Fact]
    public void Cluster_EveryFieldInvalid_FailsEachClusterPath()
    {
        var options = new ThrottleOptions();
        options.Clusters["permits"] = new ThrottleClusterOptions { PermitsPerInterval = -1 };
        options.Clusters["concurrency"] = new ThrottleClusterOptions { MaxConcurrency = -1 };
        options.Clusters["queue"] = new ThrottleClusterOptions { QueueLimit = -1 };
        options.Clusters["interval"] = new ThrottleClusterOptions { Interval = TimeSpan.Zero };
        options.Clusters["wait"] = new ThrottleClusterOptions { MaxQueueWait = TimeSpan.Zero };
        options.Clusters["pause"] = new ThrottleClusterOptions { MaxPause = TimeSpan.Zero };

        var failures = Validator().Validate(null, options).Failures!.ToList();

        Assert.Equal(6, failures.Count);
        Assert.Contains("CredProx:Throttling:Clusters:permits:PermitsPerInterval must be >= 0.", failures);
        Assert.Contains("CredProx:Throttling:Clusters:concurrency:MaxConcurrency must be >= 0.", failures);
        Assert.Contains("CredProx:Throttling:Clusters:queue:QueueLimit must be >= 0.", failures);
        Assert.Contains("CredProx:Throttling:Clusters:interval:Interval must be positive.", failures);
        Assert.Contains("CredProx:Throttling:Clusters:wait:MaxQueueWait must be positive.", failures);
        Assert.Contains("CredProx:Throttling:Clusters:pause:MaxPause must be positive.", failures);
    }

    // uint.MaxValue - 1 ms is the longest span a .NET timer accepts; one tick more throws
    // inside the limiter, the queue-wait timeout or the pause delay on every request.
    private static readonly TimeSpan TimerMax = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

    private static string TooLong(string path) =>
        $"{path} must be at most {TimerMax} (about 49.7 days, the longest span a .NET timer accepts).";

    [Fact]
    public void TimerSpans_AtTheTimerLimit_AreAccepted() =>
        AssertAccepted(new ThrottleOptions { Interval = TimerMax, MaxQueueWait = TimerMax, MaxPause = TimerMax });

    [Fact]
    public void Interval_PastTheTimerLimit_Fails() =>
        AssertFailure(
            new ThrottleOptions { Interval = TimerMax + TimeSpan.FromMilliseconds(1) },
            TooLong("CredProx:Throttling:Interval"));

    [Fact]
    public void MaxQueueWait_PastTheTimerLimit_Fails() =>
        AssertFailure(
            new ThrottleOptions { MaxQueueWait = TimeSpan.FromDays(50) },
            TooLong("CredProx:Throttling:MaxQueueWait"));

    [Fact]
    public void MaxPause_PastTheTimerLimit_Fails() =>
        AssertFailure(
            new ThrottleOptions { MaxPause = TimeSpan.MaxValue },
            TooLong("CredProx:Throttling:MaxPause"));

    [Fact]
    public void ClusterOverrides_PastTheTimerLimit_AllFail()
    {
        var options = new ThrottleOptions();
        options.Clusters["interval"] = new ThrottleClusterOptions { Interval = TimeSpan.FromDays(50) };
        options.Clusters["wait"] = new ThrottleClusterOptions { MaxQueueWait = TimeSpan.FromDays(50) };
        options.Clusters["pause"] = new ThrottleClusterOptions { MaxPause = TimeSpan.FromDays(50) };

        var failures = Validator().Validate(null, options).Failures!;

        Assert.Equal(3, failures.Count());
        Assert.Contains(TooLong("CredProx:Throttling:Clusters:interval:Interval"), failures);
        Assert.Contains(TooLong("CredProx:Throttling:Clusters:wait:MaxQueueWait"), failures);
        Assert.Contains(TooLong("CredProx:Throttling:Clusters:pause:MaxPause"), failures);
    }
}

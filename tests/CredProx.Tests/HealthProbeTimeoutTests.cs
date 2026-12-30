using CredProx;
using CredProx.Abstractions;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Time.Testing;
using Xunit;

namespace CredProx.Tests;

/// <summary>
/// A probe that never answers must not freeze the health snapshot: after
/// <see cref="CredProxHealthOptions.ProbeTimeout"/> the round records it Unhealthy and
/// moves on, whether the probe honours its cancellation token or ignores it.
/// </summary>
public sealed class HealthProbeTimeoutTests
{
    private sealed class HangingProbe(bool honoursToken) : ICredentialHealthProbe
    {
        public string Name => "hanging";

        public async ValueTask<CredProxHealthResult?> CheckAsync(CancellationToken cancellationToken)
        {
            if (honoursToken)
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            else
            {
                await new TaskCompletionSource().Task; // never completes, never looks at the token
            }

            return null;
        }
    }

    private sealed class HealthyProbe : ICredentialHealthProbe
    {
        public string Name => "healthy";

        public ValueTask<CredProxHealthResult?> CheckAsync(CancellationToken cancellationToken) => default;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task HangingProbe_TimesOutUnhealthy_AndTheSnapshotStillUpdates(bool honoursToken)
    {
        var time = new FakeTimeProvider();
        var snapshot = new CredentialHealthSnapshot();
        var options = new CredProxHealthOptions { ProbeTimeout = TimeSpan.FromSeconds(10) };
        using var service = new CredentialHealthProbeService(
            [new HangingProbe(honoursToken), new HealthyProbe()],
            snapshot,
            options,
            time,
            NullLogger<CredentialHealthProbeService>.Instance);

        await service.StartAsync(CancellationToken.None);
        try
        {
            var wallDeadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
            while (snapshot.Results.Length == 0)
            {
                Assert.True(DateTime.UtcNow < wallDeadline, "the health round never finished: a hanging probe froze the snapshot.");
                time.Advance(TimeSpan.FromSeconds(1));
                await Task.Delay(10);
            }

            var hanging = Assert.Single(snapshot.Results, r => r.Name == "hanging");
            Assert.Equal(2, hanging.Severity);
            Assert.Equal("the probe timed out after 10 s", hanging.Description);
            Assert.Equal(0, Assert.Single(snapshot.Results, r => r.Name == "healthy").Severity);
        }
        finally
        {
            // Bounded: before the timeout existed, a probe that ignores its token kept the
            // loop from ever stopping.
            using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            try
            {
                await service.StopAsync(stop.Token);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    [Fact]
    public void ProbeTimeout_DefaultsToTenSeconds_AndRejectsOutOfRangeValues()
    {
        var options = new CredProxHealthOptions();
        Assert.Equal(TimeSpan.FromSeconds(10), options.ProbeTimeout);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ProbeTimeout = TimeSpan.Zero);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ProbeTimeout = TimeSpan.FromDays(50));
        options.ProbeTimeout = TimeSpan.FromMilliseconds(uint.MaxValue - 1);
        Assert.Equal(TimeSpan.FromMilliseconds(uint.MaxValue - 1), options.ProbeTimeout);
    }

    [Fact]
    public void ProbeInterval_PastTheTimerLimit_IsRejectedWhenBound()
    {
        // PeriodicTimer refuses a period past uint.MaxValue - 1 ms, which would fault the
        // probe loop at start; the setter refuses it while configuration binds instead.
        var options = new CredProxHealthOptions();
        var ex = Assert.Throws<ArgumentOutOfRangeException>(() => options.ProbeInterval = TimeSpan.FromDays(50));
        Assert.Contains("The health probe interval must be at most 49 days.", ex.Message, StringComparison.Ordinal);
        options.ProbeInterval = TimeSpan.FromMilliseconds(uint.MaxValue - 1);
        Assert.Equal(TimeSpan.FromMilliseconds(uint.MaxValue - 1), options.ProbeInterval);
    }
}

using CredProx;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Primitives;
using Xunit;
using Yarp.ReverseProxy.Configuration;

namespace CredProx.Tests;

/// <summary>
/// The completeness hold's wrapper suppresses only a true duplicate: a change event after
/// which both the route table and the configuration data fingerprint equal the last
/// application's. One save can raise two change events (Windows raises a content event and
/// a metadata event for the same write), and the second must not re-apply the same
/// configuration. Anything else that changed the data - a secret or certificate rotation -
/// re-applies even with an identical route table. Host-independent: the events are signalled
/// directly, not through the OS.
/// </summary>
public sealed class CompletenessHeldProviderSnapshotTests
{

    /// <summary>Runs one hold episode and recovers to exactly the previous content.</summary>
    private static (
        CapturingLoggerFactory Logs,
        CompletenessHeldProxyConfigProvider Held,
        FakeProvider Provider,
        Action Break,
        Action Heal,
        Action<string> Rewrite) Episode()
    {
        var dir = Directory.CreateTempSubdirectory("y12-hold-").FullName;
        var path = Path.Combine(dir, "config.json");
        File.WriteAllText(path, "{}");
        var config = new ConfigurationBuilder().AddJsonFile(path).Build();
        var logs = new CapturingLoggerFactory();
        var completeness = new ConfigurationCompleteness(config, logs.CreateLogger("completeness"));
        var provider = new FakeProvider { Routes = [Route("a", "c")], Clusters = [Cluster("c")] };
        var held = new CompletenessHeldProxyConfigProvider(
            provider, completeness, config, logs.CreateLogger("held"));
        void RewriteJson(string json)
        {
            File.WriteAllText(path, json);
            try { config.Reload(); } // a malformed file makes Reload throw; the
            catch (InvalidDataException) { } // completeness observer still records it
        }
        return (logs, held, provider,
            () => RewriteJson("{ broken"),
            () => RewriteJson("{}"),
            RewriteJson);
    }

    [Fact]
    public async Task HoldEpisode_RecoveryToIdenticalContent_ReleasesOnceWithoutReApplying()
    {
        var (logs, held, provider, Break, Heal, _) = Episode();
        var fires = 0;
        ChangeToken.OnChange(() => held.GetConfig().ChangeToken, () => Interlocked.Increment(ref fires));

        Break();
        provider.Signal();
        await Task.Delay(100);
        Assert.Contains(logs.Entries, e => e.Message.Contains("holds the YARP route table"));

        Heal(); // recovery to exactly the previous content: identical, suppressed
        provider.Signal();
        await Task.Delay(100);
        Assert.Equal(1, logs.Entries.Count(e => e.Message.Contains("released the YARP route table")));
        Assert.Equal(0, Volatile.Read(ref fires)); // no extra application
    }

    [Fact]
    public async Task HoldEpisode_ASecondEpisodeAnnouncesAgainAfterAnIdenticalRecovery()
    {
        var (logs, held, provider, Break, Heal, _) = Episode();
        ChangeToken.OnChange(() => held.GetConfig().ChangeToken, () => { });

        Break();
        provider.Signal();
        await Task.Delay(100);
        Heal();
        provider.Signal();
        await Task.Delay(100);

        Break();
        provider.Signal();
        await Task.Delay(100);
        Assert.Equal(2, logs.Entries.Count(e => e.Message.Contains("holds the YARP route table")));
    }

    [Fact]
    public async Task SecretOnlyChangeReAppliesEvenWhenTheRouteTableIsIdentical()
    {
        var (logs, held, provider, _, _, Rewrite) = Episode();
        var fires = 0;
        ChangeToken.OnChange(() => held.GetConfig().ChangeToken, () => Interlocked.Increment(ref fires));

        provider.Signal(); // a duplicate of the startup snapshot: suppressed, no application
        await Task.Delay(100);
        Assert.Equal(0, Volatile.Read(ref fires));

        // A rotation changes only the configuration data - a secret value, as a certificate
        // rotation changes the key-per-file bundle - and leaves the route table identical.
        // The fingerprint differs from the last application, so the re-apply must happen.
        Rewrite("""{"CredProx":{"ClientSecret":"rotated"}}""");
        provider.Signal();
        await Task.Delay(100);
        Assert.Equal(1, Volatile.Read(ref fires));
    }

    [Fact]
    public async Task ValueContainingANewlineAndKeyDoesNotCollideWithTwoEntries()
    {
        var (logs, held, provider, _, _, Rewrite) = Episode();
        var fires = 0;
        ChangeToken.OnChange(() => held.GetConfig().ChangeToken, () => Interlocked.Increment(ref fires));
        // One entry whose value carries a newline and a key-like tail: a naive "key=value\n"
        // join hashes it the same as the two-entry form below.
        Rewrite("""{"a":"x\nb=c"}""");
        provider.Signal();
        await Task.Delay(100);
        Assert.Equal(1, Volatile.Read(ref fires));
        // Two entries whose naive join equals the previous configuration's. The length-prefixed
        // fingerprint differs, so this must re-apply rather than suppress.
        Rewrite("""{"a":"x","b":"c"}""");
        provider.Signal();
        await Task.Delay(100);
        Assert.Equal(2, Volatile.Read(ref fires));
    }

    [Fact]
    public async Task KeyPerFileRotationReAppliesWithoutARouteChange()
    {
        var dir = Directory.CreateTempSubdirectory("y12-keyfile-").FullName;
        var path = Path.Combine(dir, "config.json");
        File.WriteAllText(path, "{}");
        var certPath = Path.Combine(dir, "client.crt");
        File.WriteAllText(certPath, "first");
        var config = new ConfigurationBuilder()
            .AddJsonFile(path)
            .AddKeyPerFile(dir, optional: true, reloadOnChange: true)
            .Build();
        var logs = new CapturingLoggerFactory();
        var completeness = new ConfigurationCompleteness(config, logs.CreateLogger("completeness"));
        var provider = new FakeProvider { Routes = [Route("a", "c")], Clusters = [Cluster("c")] };
        var held = new CompletenessHeldProxyConfigProvider(
            provider, completeness, config, logs.CreateLogger("held"));
        var fires = 0;
        ChangeToken.OnChange(() => held.GetConfig().ChangeToken, () => Interlocked.Increment(ref fires));
        // The inner provider rebuilds on the configuration root's reload token, as YARP's does.
        ChangeToken.OnChange(config.GetReloadToken, () => provider.Signal());
        await Task.Delay(300);
        var before = Volatile.Read(ref fires);

        // Rotate the bundle: the certificate file changes, no route or cluster does.
        File.WriteAllText(certPath, "second");
        for (var attempt = 0; attempt < 50 && Volatile.Read(ref fires) == before; attempt++)
        {
            await Task.Delay(100);
        }

        Assert.True(Volatile.Read(ref fires) > before, "the key-per-file rotation must re-apply");
    }

    /// <summary>A change token whose callbacks fire once per Signal, with no re-arm chain.</summary>
    private sealed class ManualToken : IChangeToken
    {
        private readonly List<Action> _callbacks = [];

        public bool HasChanged => false;
        public bool ActiveChangeCallbacks => true;
        public CancellationToken Registration => CancellationToken.None;

        public IDisposable RegisterChangeCallback(Action<object?> callback, object? state)
        {
            _callbacks.Add(() => callback(state));
            return new Removal(this, _callbacks[^1]);
        }

        public IDisposable RegisterCallback(Action callback)
        {
            _callbacks.Add(callback);
            return new Removal(this, callback);
        }

        public void Fire()
        {
            foreach (var callback in _callbacks.ToArray())
            {
                callback();
            }
        }

        private sealed class Removal(ManualToken token, Action callback) : IDisposable
        {
            public void Dispose() => token._callbacks.Remove(callback);
        }
    }

    private sealed class FakeConfig(
        IReadOnlyList<RouteConfig> routes,
        IReadOnlyList<ClusterConfig> clusters,
        IChangeToken token) : IProxyConfig
    {
        public IReadOnlyList<RouteConfig> Routes => routes;
        public IReadOnlyList<ClusterConfig> Clusters => clusters;
        public string RevisionId => "rev";
        public IChangeToken ChangeToken => token;
    }

    private sealed class FakeProvider : IProxyConfigProvider
    {
        private readonly ManualToken _token = new();

        public IReadOnlyList<RouteConfig> Routes { get; set; } = [];
        public IReadOnlyList<ClusterConfig> Clusters { get; set; } = [];

        public IProxyConfig GetConfig() => new FakeConfig(Routes, Clusters, _token);

        /// <summary>Raises one change event.</summary>
        public void Signal() => _token.Fire();
    }

    private static RouteConfig Route(string id, string cluster) => new()
    {
        RouteId = id,
        ClusterId = cluster,
        Match = new RouteMatch { Path = "/{**catch-all}" },
    };

    private static ClusterConfig Cluster(string id) => new()
    {
        ClusterId = id,
        Destinations = new Dictionary<string, DestinationConfig>
        {
            ["up"] = new DestinationConfig { Address = "https://upstream" },
        },
    };

    [Fact]
    public async Task IdenticalReloadsAreSuppressedAndARealChangeStillApplies()
    {
        var provider = new FakeProvider { Routes = [Route("a", "c")], Clusters = [Cluster("c")] };
        var held = new CompletenessHeldProxyConfigProvider(
            provider, null, new ConfigurationBuilder().Build(),
            NullLogger<CompletenessHeldProxyConfigProvider>.Instance);

        var first = held.GetConfig();
        var fires = 0;
        ChangeToken.OnChange(() => held.GetConfig().ChangeToken, () => Interlocked.Increment(ref fires));

        provider.Signal(); // identical content, first event
        await Task.Delay(100);
        provider.Signal(); // identical content, second event
        await Task.Delay(100);
        // No fire: the identical snapshots were suppressed and the current configuration
        // keeps serving.
        Assert.Equal(0, Volatile.Read(ref fires));
        Assert.Same(first.Routes, held.GetConfig().Routes);

        provider.Routes = [Route("a", "c"), Route("b", "c")]; // a real change
        provider.Signal();
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(10);
        while (Volatile.Read(ref fires) == 0 && DateTime.UtcNow < deadline)
        {
            await Task.Delay(20);
        }

        Assert.Equal(1, Volatile.Read(ref fires)); // exactly one fire for the real change
        Assert.Equal(2, held.GetConfig().Routes.Count);
    }
}
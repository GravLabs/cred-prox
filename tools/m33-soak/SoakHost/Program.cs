using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net.Sockets;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Extensions.AspNetCore.Configuration.Secrets;
using Azure.Security.KeyVault.Secrets;
using CredProx;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;

// M33 soak host (plan §5.5): the proxy under test, configured entirely from appsettings.json
// (mounted read-write in the container so fault 5/6 can rotate config live). The only code is
// the pipeline, the fault-6 Key Vault provider wiring, and a stats collector writing the
// §5.5 soak metrics CSV.
var builder = WebApplication.CreateBuilder(args);

// Fault 6 (design decision): the real AddAzureKeyVault provider with ReloadInterval drives
// the polling reload path; only the transport reaches the loopback KV stub on WireMock
// (M29 reloadproof pattern - plain config sources do not count). The KV secret
// CredProx--Secrets--vendor-gen2-key overrides the static appsettings placeholder, so the
// rotation witness exercises the provider poll, not the file watcher.
var kvStubBase = Environment.GetEnvironmentVariable("SOAK_KV_STUB_BASE");
if (!string.IsNullOrEmpty(kvStubBase))
{
    var reloadSeconds = int.TryParse(Environment.GetEnvironmentVariable("SOAK_KV_RELOAD_S"), out var r) ? r : 10;

    // Readiness, not just ordering: depends_on starts WireMock before us but the provider's
    // Load fires at boot with two fast retries, which beat the stub's JVM accept loop
    // (smoke #1: Connection refused). Wait for a TCP accept before wiring the provider.
    var kvStubUri = new Uri(kvStubBase);
    using (var probe = new TcpClient())
    {
        using var ready = new CancellationTokenSource(TimeSpan.FromSeconds(120));
        while (true)
        {
            try
            {
                await probe.ConnectAsync(kvStubUri.DnsSafeHost, kvStubUri.Port, ready.Token);
                break;
            }
            catch (SocketException) when (!ready.IsCancellationRequested)
            {
                await Task.Delay(500);
            }
            catch (OperationCanceledException)
            {
                throw new InvalidOperationException($"KV stub {kvStubBase} not reachable within 120 s");
            }
        }
    }

    var kvClient = new SecretClient(
        new Uri("https://credprox-m33-stub.vault.local/"),
        new KvSmokeTokenCredential(),
        new SecretClientOptions { Transport = new StubEndpointTransport(new HttpClientTransport(), kvStubBase) });
    builder.Configuration.AddAzureKeyVault(kvClient, new AzureKeyVaultConfigurationOptions
    {
        ReloadInterval = TimeSpan.FromSeconds(reloadSeconds)
    });
}

// The soak config admits callers by key (CredProx:Callers); the core entry arms the
// caller-key machinery and the startup guard (ADR-0005) refuses to boot without it, so
// the key traffic k6 sends is admitted exactly as an enforcing host admits it. The soak
// config also names OAuth and LoginExchange (from 0.15: OAuth rides CredProx.Identity,
// LoginExchange the core), so the AddIdentity() chain registers them before the
// credential config binds.
// B3 (design decision 2026-11-09): faults 2/3 need the throttle pause and the circuit
// breaker live, so the config carries CredProx:Throttling and CredProx:Resilience and
// AddOperations() arms those legs (config keys name a live ClusterId (vendor)).
builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity()
    .AddOperations()
    .AddAi();
builder.Services.AddRouting();
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();
builder.Services.AddSingleton<StatsCollector>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<StatsCollector>());

builder.WebHost.UseUrls("http://0.0.0.0:8080");

// 4b unit 3 (the shape in docs/production.md §10): a malformed config save is
// silent by default, so the badconfig drill had no operator line. Log only — never
// context.Ignore: the provider has already cleared the file's data, and letting the
// reload through would rebind a gutted registry. Leaving the exception to propagate
// keeps today's behavior (token does not fire, registries untouched along with
// the secret values they resolve: on a failed load, the previous registries AND
// their secrets are kept). From unit two CredProx also chains its own observer onto
// this same source (this handler keeps running, called first) and holds rebinds and the
// secret snapshot until the file loads cleanly again - the completeness hold.
ILogger? configLoadLogger = null;
foreach (var source in builder.Configuration.Sources.OfType<FileConfigurationSource>())
{
    var path = source.Path;
    source.OnLoadException = context =>
        configLoadLogger?.LogWarning(
            "Config file '{File}' failed to reload with {Error}; keeping the running configuration.",
            path, context.Exception.GetType().Name);
}

var app = builder.Build();
configLoadLogger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("CredProx.ConfigLoad");

app.MapGet("/healthz", () => Results.Ok(new { ok = true }));
app.MapGet("/soak/stats", (StatsCollector stats) => Results.Text(stats.LatestCsvLine(), "text/plain"));
app.MapReverseProxy();

app.Run();
return 0;

/// <summary>
/// Per-interval row of the soak metrics (§5.5 "Steady soak"): RSS, GC heap, gen2/LOH sizes,
/// managed thread count, established TCP sockets, handle count, and the cumulative sums of
/// the shipped "CredProx" meter's instruments. Written to SOAK_STATS_PATH so the collector
/// survives container restarts within a run; the runner collects the file into the run dir.
/// A final row is flushed at shutdown so the sums the run ended on are on disk.
/// </summary>
internal sealed class StatsCollector : BackgroundService
{
    private readonly string _path = Environment.GetEnvironmentVariable("SOAK_STATS_PATH")
        ?? Path.Combine(Path.GetTempPath(), "soak-stats.csv");
    private readonly TimeSpan _interval = TimeSpan.FromSeconds(
        double.TryParse(Environment.GetEnvironmentVariable("SOAK_STATS_INTERVAL_S"), out var s) ? s : 30);
    private volatile string _latest = string.Empty;

    // Slice 4 metering witness: cumulative sums by instrument name of the library's own
    // "CredProx" meter, read through a MeterListener the way an outside operator reads it —
    // no parallel counter. The end-of-run pass requires the usage sums to equal the
    // stub-reported totals EXACTLY, so the sums ride every interval row.
    private readonly ConcurrentDictionary<string, long> _counterSums = new(StringComparer.Ordinal);

    // Lead ruling 2026-11-27 09:46Z + 09:47Z cap experiment: the whole-run token-refresh
    // witness must not come from WireMock (its count endpoint reads the SAME capped
    // journal - proven: 60 posts, ring 50, count 50). The product's own token counters,
    // summed by (credential, outcome|result), are cumulative and native; the gate reads
    // their end-of-run METRIC flush.
    private readonly ConcurrentDictionary<string, long> _tokenTagSums = new(StringComparer.Ordinal);

    public string LatestCsvLine() => _latest;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var fresh = !File.Exists(_path);
        using var writer = new StreamWriter(_path, append: true) { AutoFlush = true };
        if (fresh)
        {
            await writer.WriteLineAsync(
                "unix_s,rss_bytes,heap_bytes,gen2_bytes,loh_bytes,threads,tcp_established,handles," +
                "prox_requests,prox_request_bytes,prox_response_bytes,prox_in_tokens,prox_out_tokens," +
                "prox_rejected_reports,prox_read_failures");
        }

        using var listener = new MeterListener
        {
            InstrumentPublished = (instrument, l) =>
            {
                if (instrument.Meter.Name == "CredProx")
                {
                    l.EnableMeasurementEvents(instrument);
                }
            },
        };
        // net10 surface: one instance method SetMeasurementEventCallback<T> taking the
        // named MeasurementCallback<T> delegate (instrument, measurement, tags, state) —
        // the older SetMeasurementCallback extension overloads do not exist here.
        listener.SetMeasurementEventCallback<long>(
            (instrument, measurement, tags, state) =>
            {
                _counterSums.AddOrUpdate(instrument.Name, measurement, (_, v) => v + measurement);
                AddTokenTag(instrument.Name, measurement, tags);
            });
        // A double counter would fire only this callback; rounding keeps the exact-total
        // comparison meaningful (library counters are long — this is belt, not expected path).
        listener.SetMeasurementEventCallback<double>(
            (instrument, measurement, tags, state) =>
            {
                _counterSums.AddOrUpdate(instrument.Name, (long)Math.Round(measurement), (_, v) => v + (long)Math.Round(measurement));
                AddTokenTag(instrument.Name, (long)Math.Round(measurement), tags);
            });
        listener.Start();

        while (!ct.IsCancellationRequested)
        {
            await writer.WriteLineAsync(Row());
            try
            {
                await Task.Delay(_interval, ct);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }

        // Final row after the loop: the runner has stopped the load AND issues a graceful
        // `compose stop` before collecting evidence (2026-11-27 ordering fix), so in-flight
        // requests are metered by the time this shutdown row is written, and this row plus
        // the FINAL-GC/METRIC lines below are in the collected log before the scan runs.
        await writer.WriteLineAsync(Row());

        // End-of-run live-heap witness (lead ruling 2026-11-27 09:46Z): the interval gen2
        // series rose 2.8->4.9 MB over 2 h - small, but only a heap measured AFTER a forced
        // full compacting GC separates warm-up retention from a leak. The line rides the
        // host log, which the same secret scan covers, and runs once at the runner's
        // graceful stop, with the workload already stopped, so nothing allocates behind it.
        GC.Collect(GC.MaxGeneration, GCCollectionMode.Aggressive, blocking: true, compacting: true);
        var fin = GC.GetGCMemoryInfo();
        Console.WriteLine(
            $"FINAL-GC heap_bytes={fin.TotalCommittedBytes} " +
            $"gen2_bytes={(fin.GenerationInfo.Length > 2 ? fin.GenerationInfo[2].SizeAfterBytes : 0L)} " +
            $"loh_bytes={(fin.GenerationInfo.Length > 3 ? fin.GenerationInfo[3].SizeAfterBytes : 0L)} " +
            $"pinned_objects={fin.PinnedObjectsCount}");

        // The product-native refresh witness: one METRIC line per (instrument, credential,
        // outcome|result) cumulative sum — tag NAMES only, never a value. The gate's term 2e
        // reads these (and the cumulative host-log fetch greps) instead of WireMock, whose
        // count endpoint is capped-journal-bound (proven 2026-11-27).
        foreach (var kv in _tokenTagSums)
        {
            Console.WriteLine($"METRIC {kv.Key} count={kv.Value}");
        }
        // 4b (drills d1-d3): every CredProx instrument is summed in _counterSums, but the
        // METRIC loop above prints only the token counters (AddTokenTag keeps just
        // token.fetches and token.cache) — so a circuit that opened during a soak or drill
        // was collected and never printed. One line at the same witness point closes it.
        Console.WriteLine(
            $"CIRCUIT opened={Sum("credprox.resilience.circuit_opened")} " +
            $"half_opened={Sum("credprox.resilience.circuit_half_opened")} " +
            $"closed={Sum("credprox.resilience.circuit_closed")}");
    }

    private string Row()
    {
        var process = Process.GetCurrentProcess();
        process.Refresh();
        var heap = GC.GetGCMemoryInfo();
        var gen2 = heap.GenerationInfo.Length > 2 ? heap.GenerationInfo[2].SizeAfterBytes : 0L;
        var loh = heap.GenerationInfo.Length > 3 ? heap.GenerationInfo[3].SizeAfterBytes : 0L;
        var tcp = CountEstablishedTcp();
        var line = string.Format(
            System.Globalization.CultureInfo.InvariantCulture,
            "{0:0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11},{12},{13},{14}",
            DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            process.WorkingSet64,
            heap.TotalCommittedBytes,
            gen2,
            loh,
            process.Threads.Count,
            tcp,
            process.HandleCount,
            Sum("credprox.requests"),
            Sum("credprox.request.bytes"),
            Sum("credprox.response.bytes"),
            Sum("credprox.usage.input_tokens"),
            Sum("credprox.usage.output_tokens"),
            Sum("credprox.usage.rejected_reports"),
            Sum("credprox.usage.read_failures"));
        _latest = line;
        process.Dispose();
        return line;
    }

    private long Sum(string instrument) => _counterSums.TryGetValue(instrument, out var v) ? v : 0L;

    // Accumulates only the two token witnesses, keyed name|credential|outcome|result.
    // Every other instrument is value-free here and rides Sum() unchanged.
    private void AddTokenTag(string name, long delta, ReadOnlySpan<KeyValuePair<string, object?>> tags)
    {
        if (name != "credprox.token.fetches" && name != "credprox.token.cache")
        {
            return;
        }
        var credential = "?";
        var detail = "?";
        foreach (var t in tags)
        {
            if (t.Key == "credprox.credential")
            {
                credential = t.Value?.ToString() ?? "?";
            }
            else if (t.Key is "outcome" or "result")
            {
                detail = t.Value?.ToString() ?? "?";
            }
        }
        _tokenTagSums.AddOrUpdate($"{name}|{credential}|{detail}", delta, (_, v) => v + delta);
    }

    private static int CountEstablishedTcp()
    {
        var count = 0;
        foreach (var file in new[] { "/proc/net/tcp", "/proc/net/tcp6" })
        {
            try
            {
                foreach (var line in File.ReadLines(file).Skip(1))
                {
                    var fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (fields.Length > 3 && fields[3] == "01")
                    {
                        count++;
                    }
                }
            }
            catch (IOException)
            {
                // /proc not mounted (dev run outside a container): count stays partial.
            }
        }

        return count;
    }
}

/// <summary>Fixed-token stand-in (M29 reloadproof pattern): auth is not what fault 6 tests.</summary>
internal sealed class KvSmokeTokenCredential : TokenCredential
{
    public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken)
        => new(new AccessToken("soak-stub-token", DateTimeOffset.UtcNow.AddHours(1)));

    public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken)
        => new("soak-stub-token", DateTimeOffset.UtcNow.AddHours(1));
}

/// <summary>
/// Rewrites only scheme/host/port to the loopback stub, preserving the real vault URI form
/// the SecretClient was built with (M29 verdict: everything except the HTTP endpoint must be
/// the shipped path). Ported from the ACA sample's reloadproof transport.
/// </summary>
internal sealed class StubEndpointTransport : HttpPipelineTransport
{
    private readonly HttpPipelineTransport _inner;
    private readonly Uri _stubBase;

    public StubEndpointTransport(HttpPipelineTransport inner, string stubBase)
    {
        _inner = inner;
        _stubBase = new Uri(stubBase, UriKind.Absolute);
    }

    public override Request CreateRequest() => _inner.CreateRequest();

    public override void Process(HttpMessage message)
    {
        var original = Rewrite(message);
        try
        {
            _inner.Process(message);
        }
        finally
        {
            Restore(message, original);
        }
    }

    public override async ValueTask ProcessAsync(HttpMessage message)
    {
        var original = Rewrite(message);
        try
        {
            await _inner.ProcessAsync(message).ConfigureAwait(false);
        }
        finally
        {
            Restore(message, original);
        }
    }

    private (string? Scheme, string? Host, int Port) Rewrite(HttpMessage message)
    {
        var uri = message.Request.Uri;
        var original = (uri.Scheme, uri.Host, uri.Port);
        if (!string.IsNullOrEmpty(uri.Host))
        {
            message.Request.Headers.SetValue("X-Stub-Vault-Host", uri.Host);
        }

        uri.Scheme = _stubBase.Scheme;
        uri.Host = _stubBase.Host;
        uri.Port = _stubBase.Port;
        return original;
    }

    // The rewrite must not outlive the attempt: the retry policy re-runs the pipeline with
    // the SAME message, and a persisted http Uri trips BearerTokenAuthenticationPolicy's
    // non-TLS guard on attempt 2 (smoke #1's second inner exception), masking the real fault.
    private static void Restore(HttpMessage message, (string? Scheme, string? Host, int Port) original)
    {
        var uri = message.Request.Uri;
        uri.Scheme = original.Scheme;
        uri.Host = original.Host;
        uri.Port = original.Port;
    }
}

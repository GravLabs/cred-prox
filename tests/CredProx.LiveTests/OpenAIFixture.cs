using System.Diagnostics;
using Xunit;

namespace CredProx.LiveTests;

[CollectionDefinition("OpenAI")]
public sealed class OpenAICollection : ICollectionFixture<OpenAIFixture>
{
}

// Starts the OpenAI stand-in and the harness host for the offline legs, and hosts
// the live cells' env handoff. The offline provider key is a planted sk-shaped fake
// — generated shape matches the runner's grep, never a real key, never printed. The
// live cells start the same host with the central env file's real key against the
// real endpoint; nothing here reaches the network by itself, live cells only run
// when OpenAILiveFactAttribute / OpenAIBillableLiveFactAttribute armed them.
public sealed class OpenAIFixture : IDisposable
{
    // offline-only ports, clear of every existing live/offline allocation (8098/5091
    // are the AiGateway h2 stand-in's); the live run keeps its own separate port so
    // an interrupted offline host can never shadow a later live run's readiness
    // probe (5096 belongs to the agent-tokens live host)
    public const string StubUrl = "http://localhost:8101";
    public const int StubPort = 8101;
    public const string OfflineHostUrl = "http://localhost:5094";
    public const int OfflineHostPort = 5094;
    public const string LiveHostUrl = "http://localhost:5109";
    public const int LiveHostPort = 5109;

    // Planted fake for the offline legs: the real sk- prefix and a long body, so the
    // leak scanner and the value-shape checks bite on exactly the shape the runner
    // greps. It is a test fixture value, not a secret and never sent anywhere.
    public const string StubApiKey = "sk-offlinestubfake-ZZZZZZZZZZZZZZZZZZZZZZZZ";

    private readonly string _sampleBin = LiveHosts.LocateBin(
        Path.Combine("samples", "OpenAI"), "OpenAI.dll");
    private readonly string _stubBin = LiveHosts.LocateBin(
        Path.Combine("samples", "OpenAI", "StubApi"), "StubApi.dll");
    private readonly List<Process> _hosts = [];
    private Process? _stub;
    private IReadOnlyCollection<string> _secretValues = [];

    public HttpClient Stub { get; } = new() { BaseAddress = new Uri(StubUrl) };

    public async Task StartStubAsync(string? doctor = null)
    {
        // Our own previous stub is ours to replace: stop it (kill waits for exit),
        // and only then is a still-bound port evidence of a foreign holder.
        StopStub();
        LiveHosts.EnsurePortsFree(StubPort);
        var env = new Dictionary<string, string>
        {
            ["Stub__ProviderKey"] = StubApiKey,
            ["Urls"] = StubUrl,
        };
        if (doctor is not null)
        {
            env["Stub__Doctor"] = doctor;
        }

        _stub = LiveHosts.Start(_stubBin, "StubApi.dll", env);
        await LiveHosts.WaitUntilAsync(
            async () =>
            {
                try
                {
                    using var response = await Stub.GetAsync("/__calls");
                    return response.IsSuccessStatusCode;
                }
                catch (HttpRequestException)
                {
                    return false; // still warming
                }
            },
            "the OpenAI stand-in never served its port");
    }

    public int StubCalls() =>
        int.Parse(Stub.GetStringAsync("/__calls").GetAwaiter().GetResult());

    public LiveHosts.RunningHost StartHost(
        Dictionary<string, string> env,
        IReadOnlyCollection<string> secretValues,
        int hostPort)
    {
        StopHosts();
        LiveHosts.EnsurePortsFree(hostPort);
        _secretValues = secretValues;
        var process = LiveHosts.Start(_sampleBin, "OpenAI.dll", env);
        _hosts.Add(process);
        return new LiveHosts.RunningHost(process);
    }

    // Readiness via a deliberately non-route probe path, so readiness never dials
    // the vendor (every real route would carry the provider key).
    public async Task WaitForHostAsync(LiveHosts.RunningHost host, string hostUrl, int seconds = 90)
    {
        using var probe = new HttpClient();
        try
        {
            await LiveHosts.WaitUntilAsync(
                async () =>
                {
                    if (host.Process.HasExited)
                    {
                        throw new InvalidOperationException(
                            $"the OpenAI harness host exited early " +
                            $"(code {host.Process.ExitCode}):\n" +
                            SecretLeakScanner.Sanitize(host.Stderr, _secretValues));
                    }

                    try
                    {
                        using var _ = await probe.GetAsync(hostUrl + "/live-probe-not-a-route");
                        return true;
                    }
                    catch (HttpRequestException)
                    {
                        return false; // still warming
                    }
                },
                "the OpenAI harness host never served its port within 90 s",
                seconds);
        }
        catch (InvalidOperationException)
        {
            // "never ready" is where a config refusal or a wrong bind surfaces —
            // the sanitized host output is the diagnosis, so the failure carries it.
            throw new InvalidOperationException(
                "the OpenAI harness host never served its port; sanitized host output:\n" +
                SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, _secretValues));
        }
    }

    public void Dispose()
    {
        StopHosts();
        StopStub();
        Stub.Dispose();
    }

    private void StopHosts()
    {
        foreach (var host in _hosts)
        {
            try
            {
                host.Kill(entireProcessTree: true);
                host.WaitForExit();
            }
            catch (InvalidOperationException)
            {
                // already gone
            }

            host.Dispose();
        }

        _hosts.Clear();
    }

    private void StopStub()
    {
        if (_stub is null)
        {
            return;
        }

        try
        {
            _stub.Kill(entireProcessTree: true);
            _stub.WaitForExit();
        }
        catch (InvalidOperationException)
        {
            // already gone
        }

        _stub.Dispose();
        _stub = null;
    }
}

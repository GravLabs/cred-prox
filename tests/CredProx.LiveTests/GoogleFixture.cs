using System.Diagnostics;
using System.Security.Cryptography;
using Xunit;

namespace CredProx.LiveTests;

[CollectionDefinition("Google")]
public sealed class GoogleCollection : ICollectionFixture<GoogleFixture>
{
}

// Starts the Google stand-in and the harness host for the offline legs, and hosts
// the live cell's env handoff. Offline: the fixture generates an RSA key pair per
// run — the private PEM half goes to the host as the secret the docs' SigningKey
// names, the public SPKI half (base64) goes to the stub, which verifies the minted
// assertion's RS256 signature. Neither half is committed or printed; any failure
// text goes through the leak scanner first. Live: the same host starts with the
// central env file's values (the decoded PEM key and the service-account email) and
// the real endpoints — nothing about this fixture reaches the network by itself,
// live cells only run when GoogleLiveFactAttribute armed them.
public sealed class GoogleFixture : IDisposable
{
    // offline-only ports, clear of every existing live/offline allocation; the live
    // run keeps its own separate port so an interrupted offline host can never
    // shadow a later live run's readiness probe
    public const string StubUrl = "http://localhost:8100";
    public const int StubPort = 8100;
    public const string OfflineHostUrl = "http://localhost:5093";
    public const int OfflineHostPort = 5093;
    public const string LiveHostUrl = "http://localhost:5095";
    public const int LiveHostPort = 5095;

    // the read-only scope the row picked: no billing account and no IAM role needed
    public const string DriveMetadataReadonlyScope =
        "https://www.googleapis.com/auth/drive.metadata.readonly";

    private readonly RSA _signingKey = RSA.Create(2048);
    private readonly string _sampleBin = LiveHosts.LocateBin(
        Path.Combine("samples", "Google"), "Google.dll");
    private readonly string _stubBin = LiveHosts.LocateBin(
        Path.Combine("samples", "Google", "StubApi"), "StubApi.dll");
    private readonly List<Process> _hosts = [];
    private Process? _stub;
    private IReadOnlyCollection<string> _secretValues = [];

    // The offline planted signing material: PEM private key for the host's secret
    // slot, base64 SPKI public key for the stub's verification. Fixture values, not
    // committed and never printed — the same discipline as the planted provider keys.
    public string PrivateKeyPem => _signingKey.ExportPkcs8PrivateKeyPem();
    public string PublicKeySpkiBase64 =>
        Convert.ToBase64String(_signingKey.ExportSubjectPublicKeyInfo());

    public HttpClient Stub { get; } = new() { BaseAddress = new Uri(StubUrl) };

    public async Task StartStubAsync(string? doctor = null)
    {
        // Our own previous stub is ours to replace: stop it (kill waits for exit),
        // and only then is a still-bound port evidence of a foreign holder.
        StopStub();
        LiveHosts.EnsurePortsFree(StubPort);
        var env = new Dictionary<string, string>
        {
            ["Stub__PublicKeySpkiBase64"] = PublicKeySpkiBase64,
            ["Stub__ExpectedScope"] = DriveMetadataReadonlyScope,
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
            "the Google stand-in never served its port");
    }

    public int StubCalls() =>
        int.Parse(Stub.GetStringAsync("/__calls").GetAwaiter().GetResult());

    public int StubMinted() =>
        int.Parse(Stub.GetStringAsync("/__minted").GetAwaiter().GetResult());

    public LiveHosts.RunningHost StartHost(
        Dictionary<string, string> env,
        IReadOnlyCollection<string> secretValues,
        int hostPort)
    {
        StopHosts();
        LiveHosts.EnsurePortsFree(hostPort);
        _secretValues = secretValues;
        var process = LiveHosts.Start(_sampleBin, "Google.dll", env);
        _hosts.Add(process);
        return new LiveHosts.RunningHost(process);
    }

    // Readiness via a deliberately non-route probe path, so readiness never drives
    // a token exchange (every other CredProx route would mint a real assertion).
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
                            $"the Google harness host exited early " +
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
                "the Google harness host never served its port within 90 s",
                seconds);
        }
        catch (InvalidOperationException)
        {
            // "never ready" is where a config refusal or a wrong bind surfaces —
            // the sanitized host output is the diagnosis, so the failure carries it.
            throw new InvalidOperationException(
                "the Google harness host never served its port; sanitized host output:\n" +
                SecretLeakScanner.Sanitize(host.Stdout + host.Stderr, _secretValues));
        }
    }

    public void Dispose()
    {
        StopHosts();
        StopStub();
        Stub.Dispose();
        _signingKey.Dispose();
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

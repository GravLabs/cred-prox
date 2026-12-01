using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace CredProx.SampleSmokes;

// The offline world of the Google sample: the harness host and the Google stand-in
// (StubApi, its own project) run as separate `dotnet exec` processes; the cells
// drive the one proxy route over a real socket. The stand-in verifies the RS256
// assertion the built-in mints and exchanges it for an access token the host then
// carries on the proxied call. The key pair is generated per run and never
// committed or printed — the same offline shape as the live harness's scaffold,
// at smoke weight.
[CollectionDefinition("Google")]
public sealed class GoogleCollection : ICollectionFixture<GoogleFixture>
{
}

public sealed class GoogleFixture : IAsyncLifetime
{
    public const string SampleUrl = "http://localhost:5111";
    public const string StubUrl = "http://localhost:8110";
    public const string DriveScopeUrl = "https://www.googleapis.com/auth/drive.metadata.readonly";
    public const string CallerKeyRaw = "smoke-google-caller-key-offline-0123456789";
    private const string IssuerEmail = "harness@credprox-test.iam.gserviceaccount.com";

    private readonly RSA _signingKey = RSA.Create(2048);
    private readonly string _callerKeyHash =
        "sha256:" + Convert.ToHexString(
            SHA256.HashData(Encoding.UTF8.GetBytes(CallerKeyRaw))).ToLowerInvariant();
    private string _sampleBin = "";
    private string _stubBin = "";
    private readonly StringBuilder _hostOutput = new();
    private readonly object _outputLock = new();
    private Process? _sample;
    private Process? _stub;

    public HttpClient Sample { get; } = new() { BaseAddress = new Uri(SampleUrl) };
    public HttpClient Stub { get; } = new() { BaseAddress = new Uri(StubUrl) };

    public async Task InitializeAsync()
    {
        try
        {
            await InitCoreAsync();
        }
        catch
        {
            // A failed init must not leave the next run a victim: a half-started host
            // or stub keeps its ports and poisons later runs. Tear down whatever
            // exists (best effort), then surface the real failure.
            try
            {
                await DisposeAsync();
            }
            catch
            {
                // Cleanup failing is secondary; the init failure is the reportable one.
            }

            throw;
        }
    }

    public async Task<(int Status, string Body)> GetAboutAsync(string? callerKey)
    {
        using var request = new HttpRequestMessage(
            HttpMethod.Get, "/google/drive/v3/about?fields=user");
        if (callerKey is not null)
        {
            request.Headers.Add("X-CredProx-Key", callerKey);
        }

        // A caller-side bearer is sent on purpose: if CredProx ever forwarded it
        // alongside the minted token, the stand-in would answer 401 and this
        // cell would fail — the 200 is the header-hygiene proof too.
        request.Headers.Add("Authorization", "Bearer caller-side-token-9000");
        using var response = await Sample.SendAsync(request);
        return ((int)response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    public async Task<int> StubIntAsync(string path) =>
        int.Parse(await Stub.GetStringAsync(path));

    private async Task InitCoreAsync()
    {
        (_sampleBin, _stubBin) = LocateBins();
        SmokePorts.EnsureFreeFor("Google");

        _stub = StartProcess(_stubBin, "StubApi.dll", new Dictionary<string, string>
        {
            ["Stub__PublicKeySpkiBase64"] =
                Convert.ToBase64String(_signingKey.ExportSubjectPublicKeyInfo()),
            ["Stub__ExpectedScope"] = DriveScopeUrl,
            ["Urls"] = StubUrl,
        });
        await WaitUntilAsync(async () =>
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
        }, "the Google stand-in never served its port");

        var signingKeyPem = _signingKey.ExportPkcs8PrivateKeyPem();
        _sample = StartProcess(_sampleBin, "Google.dll", new Dictionary<string, string>
        {
            ["Urls"] = SampleUrl,
            ["CredProx__Destinations__google__Template"] = StubUrl,
            ["CredProx__Credentials__google__Type"] = "JwtAssertion",
            ["CredProx__Credentials__google__Algorithm"] = "RS256",
            ["CredProx__Credentials__google__SigningKey"] = "secret:google-signing-key",
            ["CredProx__Credentials__google__Issuer"] = IssuerEmail,
            ["CredProx__Credentials__google__Audience"] = "https://oauth2.googleapis.com/token",
            ["CredProx__Credentials__google__Scope"] = DriveScopeUrl,
            ["CredProx__Credentials__google__ScopeInAssertion"] = "true",
            ["CredProx__Credentials__google__Exchange"] = "JwtBearerGrant",
            ["CredProx__Credentials__google__TokenEndpoint"] = StubUrl + "/token",
            ["CredProx__Secrets__google-signing-key"] = signingKeyPem,
            ["ReverseProxy__Routes__google__ClusterId"] = "google",
            ["ReverseProxy__Routes__google__Match__Path"] = "/google/{**catch-all}",
            ["ReverseProxy__Routes__google__Transforms__0__PathRemovePrefix"] = "/google",
            ["ReverseProxy__Routes__google__Metadata__CredProx.Destination"] = "google",
            ["ReverseProxy__Routes__google__Metadata__CredProx.Credential"] = "google",
            ["ReverseProxy__Clusters__google__Destinations__google__Address"] = StubUrl + "/",
            ["CredProx__Callers__smoke-about__Keys__0__KeyId"] = "smoke-about-key",
            ["CredProx__Callers__smoke-about__Keys__0__KeyHash"] = _callerKeyHash,
            ["CredProx__Callers__smoke-about__Operations__0__Route"] = "google",
            ["CredProx__Callers__smoke-about__Operations__0__Methods__0"] = "GET",
            ["CredProx__Callers__smoke-about__Operations__0__Paths__0"] = "/google/drive/v3/about",
        });

        // Readiness via a deliberately non-route probe path, so readiness never
        // drives a token exchange (every real route would mint an assertion).
        using var probe = new HttpClient();
        await WaitUntilAsync(async () =>
        {
            if (_sample.HasExited)
            {
                throw new InvalidOperationException(
                    $"the Google host exited early (code {_sample.ExitCode}):\n{Tail()}");
            }

            try
            {
                using var _ = await probe.GetAsync(SampleUrl + "/smoke-probe-not-a-route");
                return true;
            }
            catch (HttpRequestException)
            {
                return false; // still binding its sockets
            }
        }, "the Google host never served its port within 90 s");
    }

    private Process StartProcess(string bin, string dll, Dictionary<string, string> env)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "dotnet",
            WorkingDirectory = bin,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("exec");
        psi.ArgumentList.Add(Path.Combine(bin, dll));
        foreach (var (key, value) in env)
        {
            psi.Environment[key] = value;
        }

        var process = Process.Start(psi) ?? throw new InvalidOperationException($"no {dll}");
        process.OutputDataReceived += (_, e) => Append(e.Data);
        process.ErrorDataReceived += (_, e) => Append(e.Data);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return process;
    }

    private static async Task WaitUntilAsync(
        Func<Task<bool>> probe, string failure, int seconds = 90)
    {
        for (var attempt = 0; attempt < seconds; attempt++)
        {
            if (await probe())
            {
                return;
            }

            await Task.Delay(1000);
        }

        throw new InvalidOperationException(failure);
    }

    public async Task DisposeAsync()
    {
        foreach (var process in new[] { _sample, _stub }.Where(p => p is not null).Cast<Process>())
        {
            try
            {
                process.Kill(entireProcessTree: true);
                await process.WaitForExitAsync();
            }
            catch (InvalidOperationException)
            {
                // already gone
            }

            process.Dispose();
        }

        _sample = null;
        _stub = null;
        Sample.Dispose();
        Stub.Dispose();
        _signingKey.Dispose();
    }

    private static (string SampleBin, string StubBin) LocateBins()
    {
        var own = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        var parts = own.Split(Path.DirectorySeparatorChar);
        var binIndex = Array.IndexOf(parts, "bin");
        if (binIndex < 3)
        {
            throw new InvalidOperationException($"unexpected test assembly location '{own}'");
        }

        var repoRoot = string.Join(Path.DirectorySeparatorChar, parts.Take(binIndex - 2));
        var configuration = parts[binIndex + 1];
        var sampleBin = Path.Combine(
            repoRoot, "samples", "Google", "bin", configuration, "net10.0");
        var stubBin = Path.Combine(
            repoRoot, "samples", "Google", "StubApi", "bin", configuration, "net10.0");
        if (!File.Exists(Path.Combine(sampleBin, "Google.dll")))
        {
            throw new InvalidOperationException(
                $"no built Google host at '{sampleBin}' — build the sample first");
        }

        if (!File.Exists(Path.Combine(stubBin, "StubApi.dll")))
        {
            throw new InvalidOperationException(
                $"no built Google stand-in at '{stubBin}' — build the sample first");
        }

        return (sampleBin, stubBin);
    }

    private void Append(string? line)
    {
        if (line is null)
        {
            return;
        }

        lock (_outputLock)
        {
            _hostOutput.AppendLine(line);
        }
    }

    private string Tail()
    {
        lock (_outputLock)
        {
            var all = _hostOutput.ToString();
            return all.Length <= 2000 ? all : all[^2000..];
        }
    }
}

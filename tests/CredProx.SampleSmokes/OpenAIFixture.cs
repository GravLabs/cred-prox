using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace CredProx.SampleSmokes;

// The offline world of the OpenAI sample: the harness host and the OpenAI stand-in
// (StubApi, its own project) run as separate `dotnet exec` processes; the cells
// drive the proxy routes over a real socket. The stand-in answers only to the
// planted provider key and reflects usage in its chat reply — a fixture value,
// sk-shaped on purpose, never a real key and never sent anywhere real.
[CollectionDefinition("OpenAI")]
public sealed class OpenAICollection : ICollectionFixture<OpenAIFixture>
{
}

public sealed class OpenAIFixture : IAsyncLifetime
{
    public const string SampleUrl = "http://localhost:5112";
    public const string StubUrl = "http://localhost:8111";
    public const string StubApiKey = "sk-smokestubfake-ABCDEFGHABCDEFGHABCDEFGH";
    public const string CallerKeyRaw = "smoke-openai-caller-key-offline-0123456789";

    // The deliberate caller-side bearer every SendAsync attaches (see below).
    // The echo-key smoke cell asserts against this same const, so no future
    // edit can silently weaken the assertion by moving one copy of the text.
    public const string CallerSideBearer = "caller-side-token-9000";

    private const string ChatBody =
        """
        {"model":"stub-mini","max_completion_tokens":8,
         "messages":[{"role":"user","content":"hi"}]}
        """;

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

    public async Task<(int Status, string Body)> ChatAsync(string? callerKey)
    {
        return await SendAsync(HttpMethod.Post, "/openai/v1/chat/completions", callerKey, ChatBody);
    }

    public async Task<(int Status, string Body)> ModelsAsync(string? callerKey)
    {
        return await SendAsync(HttpMethod.Get, "/openai/v1/models", callerKey, content: null);
    }

    private async Task<(int Status, string Body)> SendAsync(
        HttpMethod method, string path, string? callerKey, string? content)
    {
        using var request = new HttpRequestMessage(method, path);
        if (callerKey is not null)
        {
            request.Headers.Add("X-CredProx-Key", callerKey);
        }

        // A caller-side bearer is sent on purpose: if CredProx ever forwarded it
        // alongside the provider key, the stand-in's key gate would answer 401 and
        // the 200-path cells would fail — the 200 is the header-hygiene proof too.
        request.Headers.Add("Authorization", $"Bearer {CallerSideBearer}");
        if (content is not null)
        {
            request.Content = new StringContent(content, Encoding.UTF8, "application/json");
        }

        using var response = await Sample.SendAsync(request);
        return ((int)response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    private async Task InitCoreAsync()
    {
        (_sampleBin, _stubBin) = LocateBins();
        SmokePorts.EnsureFreeFor("OpenAI");

        _stub = StartProcess(_stubBin, "StubApi.dll", StubEnv(doctor: null));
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
        }, "the OpenAI stand-in never served its port");

        _sample = StartProcess(_sampleBin, "OpenAI.dll", new Dictionary<string, string>
        {
            ["Urls"] = SampleUrl,
            ["CredProx__Destinations__openai__Template"] = StubUrl,
            ["CredProx__Credentials__openai__Type"] = "StaticKey",
            ["CredProx__Credentials__openai__Location"] = "Header",
            ["CredProx__Credentials__openai__Name"] = "Authorization",
            ["CredProx__Credentials__openai__Prefix"] = "Bearer ",
            ["CredProx__Credentials__openai__Secret"] = "secret:openai-api-key",
            ["CredProx__Secrets__openai-api-key"] = StubApiKey,
            ["ReverseProxy__Routes__openai__ClusterId"] = "openai",
            ["ReverseProxy__Routes__openai__Match__Path"] = "/openai/{**catch-all}",
            ["ReverseProxy__Routes__openai__Transforms__0__PathRemovePrefix"] = "/openai",
            ["ReverseProxy__Routes__openai__Metadata__CredProx.Destination"] = "openai",
            ["ReverseProxy__Routes__openai__Metadata__CredProx.Credential"] = "openai",
            ["ReverseProxy__Clusters__openai__Destinations__openai__Address"] = StubUrl + "/",
            ["CredProx__Callers__smoke-openai__Keys__0__KeyId"] = "smoke-openai-key",
            ["CredProx__Callers__smoke-openai__Keys__0__KeyHash"] = _callerKeyHash,
            ["CredProx__Callers__smoke-openai__Operations__0__Route"] = "openai",
            ["CredProx__Callers__smoke-openai__Operations__0__Methods__0"] = "GET",
            ["CredProx__Callers__smoke-openai__Operations__0__Paths__0"] = "/openai/v1/models",
            ["CredProx__Callers__smoke-openai__Operations__1__Route"] = "openai",
            ["CredProx__Callers__smoke-openai__Operations__1__Methods__0"] = "POST",
            ["CredProx__Callers__smoke-openai__Operations__1__Paths__0"] =
                "/openai/v1/chat/completions",
        });

        // Readiness via a deliberately non-route probe path, so readiness never
        // sends the provider key anywhere (every real route would carry it).
        using var probe = new HttpClient();
        await WaitUntilAsync(async () =>
        {
            if (_sample.HasExited)
            {
                throw new InvalidOperationException(
                    $"the OpenAI host exited early (code {_sample.ExitCode}):\n{Tail()}");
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
        }, "the OpenAI host never served its port within 90 s");
    }

    private static Dictionary<string, string> StubEnv(string? doctor)
    {
        var env = new Dictionary<string, string>
        {
            ["Stub__ProviderKey"] = StubApiKey,
            ["Urls"] = StubUrl,
        };
        if (doctor is not null)
        {
            env["Stub__Doctor"] = doctor;
        }

        return env;
    }

    // Re-arms the stand-in by restarting it: the doctor arm is read once at stub
    // start, so there is no way to change it on a live process. Cells that arm it
    // must pass doctor: null again in a finally so the shared fixture stays clean.
    public async Task ArmStubDoctorAsync(string? doctor)
    {
        if (_stub is not null)
        {
            try
            {
                _stub.Kill(entireProcessTree: true);
                await _stub.WaitForExitAsync();
            }
            catch (InvalidOperationException)
            {
                // already gone
            }

            _stub.Dispose();
        }

        _stub = StartProcess(_stubBin, "StubApi.dll", StubEnv(doctor));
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
        }, "the OpenAI stand-in never served its port after re-arming");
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
            repoRoot, "samples", "OpenAI", "bin", configuration, "net10.0");
        var stubBin = Path.Combine(
            repoRoot, "samples", "OpenAI", "StubApi", "bin", configuration, "net10.0");
        if (!File.Exists(Path.Combine(sampleBin, "OpenAI.dll")))
        {
            throw new InvalidOperationException(
                $"no built OpenAI host at '{sampleBin}' — build the sample first");
        }

        if (!File.Exists(Path.Combine(stubBin, "StubApi.dll")))
        {
            throw new InvalidOperationException(
                $"no built OpenAI stand-in at '{stubBin}' — build the sample first");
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

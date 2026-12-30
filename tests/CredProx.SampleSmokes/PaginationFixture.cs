using System.Diagnostics;
using System.Net.Http.Json;
using System.Text;
using Xunit;

namespace CredProx.SampleSmokes;

// The offline world of the Pagination sample: the paged-vendor stand-in (StubApi, its own
// project) plus the host carrying the example pagination feature. The client id and
// secret are the stand-in's own shipped demo values, nothing real. StartHost stops the
// previous live host first, so cells never race over the sample's port.
[CollectionDefinition("Pagination")]
public sealed class PaginationCollection : ICollectionFixture<PaginationFixture>
{
}

public sealed class PaginationFixture : IAsyncLifetime
{
    public const string HostUrl = "http://localhost:5115";
    public const string StubUrl = "http://localhost:8113";

    private string _sampleBin = "";
    private string _stubBin = "";
    private readonly List<Process> _liveHosts = [];
    private Process? _stub;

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
            // keeps its port and poisons later runs. Tear down whatever exists (best
            // effort), then surface the real failure.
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

    private async Task InitCoreAsync()
    {
        (_sampleBin, _stubBin) = LocateBins();
        SmokePorts.EnsureFreeFor("Pagination");

        _stub = StartProcess(_stubBin, "StubApi.dll", []);
        await WaitUntilAsync(async () =>
        {
            try
            {
                using var response = await Stub.GetAsync("/__tokens");
                return response.IsSuccessStatusCode;
            }
            catch (HttpRequestException)
            {
                return false; // still warming
            }
        }, "the paged-vendor stand-in never served its port");
    }

    public async Task DisposeAsync()
    {
        foreach (var process in _liveHosts.Concat([_stub]).Where(p => p is not null).Cast<Process>())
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

        _liveHosts.Clear();
        _stub = null;
        Stub.Dispose();
    }

    /// <summary>A host process with its output drained into readable strings.</summary>
    public sealed class RunningHost
    {
        private readonly StringBuilder _stdout = new();
        private readonly StringBuilder _stderr = new();

        internal RunningHost(Process process)
        {
            Process = process;
            process.OutputDataReceived += (_, e) =>
            {
                lock (_stdout)
                {
                    _stdout.AppendLine(e.Data);
                }
            };
            process.ErrorDataReceived += (_, e) =>
            {
                lock (_stderr)
                {
                    _stderr.AppendLine(e.Data);
                }
            };
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
        }

        public Process Process { get; }

        public string Stdout
        {
            get { lock (_stdout) { return _stdout.ToString(); } }
        }

        public string Stderr
        {
            get { lock (_stderr) { return _stderr.ToString(); } }
        }
    }

    /// <summary>
    /// Starts the sample host as shipped (its appsettings already point at the stand-in),
    /// replacing any live host from a previous cell, and waits for it to serve.
    /// <paramref name="extraEnv"/> overrides configuration, such as the caps.
    /// </summary>
    public async Task<RunningHost> StartHostAsync(Dictionary<string, string>? extraEnv = null)
    {
        StopLiveHosts();
        await Stub.PostAsync("/__reset", null);

        var process = StartProcess(_sampleBin, "Pagination.dll", extraEnv ?? []);
        _liveHosts.Add(process);
        var host = new RunningHost(process);

        // The probe path is not a proxy route: readiness must not reach the stand-in.
        using var probe = new HttpClient();
        await WaitUntilAsync(async () =>
        {
            if (host.Process.HasExited)
            {
                throw new InvalidOperationException(
                    $"the Pagination host exited early (code {host.Process.ExitCode}):\n{host.Stderr}");
            }

            try
            {
                using var ok = await probe.GetAsync(HostUrl + "/readiness-probe");
                return true;
            }
            catch (HttpRequestException)
            {
                return false; // still warming
            }
        }, "the Pagination host never served its port within 90 s");

        return host;
    }

    /// <summary>Every data request the stand-in received since the host started.</summary>
    public async Task<JournalEntry[]> JournalAsync() =>
        await Stub.GetFromJsonAsync<JournalEntry[]>("/__journal") ?? [];

    public async Task<int> TokensIssuedAsync() => int.Parse(await Stub.GetStringAsync("/__tokens"));

    public async Task ExpireTokenAfterPageAsync(int page)
    {
        using var response = await Stub.PostAsync($"/__expire-after?page={page}", null);
        response.EnsureSuccessStatusCode();
    }

    public sealed record JournalEntry(string Path, string Query, string Host, string Authorization, string ApiVersion, bool Authorized);

    private void StopLiveHosts()
    {
        foreach (var host in _liveHosts)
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

        _liveHosts.Clear();
    }

    private static Process StartProcess(string bin, string dll, Dictionary<string, string> env)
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

        return Process.Start(psi) ?? throw new InvalidOperationException($"could not start {dll}");
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> probe, string failure, int seconds = 90)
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
        var sampleBin = Path.Combine(repoRoot, "samples", "Pagination", "bin", configuration, "net10.0");
        var stubBin = Path.Combine(repoRoot, "samples", "Pagination", "StubApi", "bin", configuration, "net10.0");
        if (!File.Exists(Path.Combine(sampleBin, "Pagination.dll")))
        {
            throw new InvalidOperationException(
                $"no built Pagination host at '{sampleBin}' — build the sample first");
        }

        if (!File.Exists(Path.Combine(stubBin, "StubApi.dll")))
        {
            throw new InvalidOperationException(
                $"no built Pagination stub at '{stubBin}' — build the sample first");
        }

        return (sampleBin, stubBin);
    }
}

using System.Diagnostics;
using System.Net.Sockets;
using Xunit;
namespace CredProx.SampleSmokes;
// The offline world of the WebSocketEcho sample: the StubApi process holding the
// WebSocket echo endpoint and the sample host as separate `dotnet exec`
// processes, plus a second host instance with scrubbing on for the refusal
// witness. The stub value for the static key rides the host's environment, so
// nothing secret is committed. StartHost stops the previous live host first, so
// cells never race over the sample's port.
[CollectionDefinition("WebSocketEcho")]
public sealed class WebSocketEchoCollection : ICollectionFixture<WebSocketEchoFixture>
{
}
public sealed class WebSocketEchoFixture : IAsyncLifetime
{
    public const string HostUrl = "http://localhost:5117";
    public const string ScrubbingHostUrl = "http://localhost:5118";
    public const string StubUrl = "http://localhost:8114";
    public const string DemoKey = "demo-token";
    private string _repoRoot = "";
    private string _configuration = "Debug";
    private readonly List<Process> _live = [];
    public async Task InitializeAsync()
    {
        (_repoRoot, _configuration) = LocateBins();
        SmokePorts.EnsureFreeFor("WebSocketEcho");
        var stub = StartProcess(
            Path.Combine(_repoRoot, "samples", "WebSocketEcho", "StubApi", "bin", _configuration, "net10.0"),
            "StubApi.dll",
            new Dictionary<string, string> { ["ASPNETCORE_URLS"] = StubUrl });
        _live.Add(stub);
        await WaitUntilAsync(async () =>
        {
            try
            {
                using var client = new HttpClient { BaseAddress = new Uri(StubUrl) };
                using var response = await client.GetAsync("/__calls");
                return response.IsSuccessStatusCode;
            }
            catch (HttpRequestException)
            {
                return false; // still warming
            }
        }, "the WebSocket echo stand-in never served its port");
    }
    /// <summary>Starts the sample host; the scrubbing arm gets the opt-out turned back on.</summary>
    public Process StartHost(bool scrubbing)
    {
        var env = new Dictionary<string, string>
        {
            ["CredProx__Secrets__wif-key"] = DemoKey,
        };
        if (scrubbing)
        {
            env["CredProx__Scrubbing__Enabled"] = "true";
            // The sample's appsettings carries its own Urls key; the environment
            // variable for that key is the key itself, and it outranks appsettings.
            env["Urls"] = ScrubbingHostUrl;
        }

        var host = StartProcess(
            Path.Combine(_repoRoot, "samples", "WebSocketEcho", "bin", _configuration, "net10.0"),
            "WebSocketEcho.dll",
            env);
        _live.Add(host);
        return host;
    }
    public async Task WaitForPortAsync(string url)
    {
        var port = new Uri(url).Port;
        await WaitUntilAsync(async () =>
        {
            using var client = new TcpClient();
            var connect = client.ConnectAsync("localhost", port);
            var done = await Task.WhenAny(connect, Task.Delay(500)) == connect;
            return done && client.Connected;
        }, $"the host never bound {url} within 60 s", 60);
    }
    public async Task<string> StubAuthAsync()
    {
        using var client = new HttpClient { BaseAddress = new Uri(StubUrl) };
        return await client.GetStringAsync("/__auth");
    }
    public async Task DisposeAsync()
    {
        foreach (var process in _live)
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

        _live.Clear();
    }
    private static (string RepoRoot, string Configuration) LocateBins()
    {
        var own = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        var parts = own.Split(Path.DirectorySeparatorChar);
        var binIndex = Array.IndexOf(parts, "bin");
        if (binIndex < 3)
        {
            throw new InvalidOperationException($"unexpected test assembly location '{own}'");
        }

        var repoRoot = string.Join(Path.DirectorySeparatorChar, parts.Take(binIndex - 2));
        return (repoRoot, parts[binIndex + 1]);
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

        return Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start {dll}");
    }
    private static async Task WaitUntilAsync(Func<Task<bool>> probe, string failure, int seconds = 30)
    {
        for (var attempt = 0; attempt < seconds * 2; attempt++)
        {
            if (await probe())
            {
                return;
            }

            await Task.Delay(500);
        }

        throw new InvalidOperationException(failure);
    }
}
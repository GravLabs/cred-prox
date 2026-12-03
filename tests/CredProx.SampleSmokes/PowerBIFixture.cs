using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Xunit;

namespace CredProx.SampleSmokes;

// The offline world of the PowerBI sample: the stand-in vendor from the sample's
// own compose file (form login + three cursor-paged pages) and the sample host
// running as a separate `dotnet exec` process. Cells that inspect the vendor
// journal reset it first so they stay independent of execution order.
[CollectionDefinition("PowerBI")]
public sealed class PowerBICollection : ICollectionFixture<PowerBIFixture>
{
}

public sealed class PowerBIFixture : IAsyncLifetime
{
    public const string SampleUrl = "http://localhost:5113";
    public const string StubUrl = "http://localhost:8112";
    public const string GoodKey = "powerbi-report-key-2026";
    public const string WrongKey = "powerbi-report-key-WRONG";
    public const string VendorSession = "sess-records-live-001";

    // Set by InitializeAsync before any cell can see them.
    private string _repoRoot = "";
    private string _sampleBin = "";
    private readonly StringBuilder _hostOutput = new();
    private readonly object _outputLock = new();
    private Process? _sample;

    public HttpClient Sample { get; } = new() { BaseAddress = new Uri(SampleUrl) };
    public HttpClient StubAdmin { get; } = new() { BaseAddress = new Uri(StubUrl) };

    public async Task InitializeAsync()
    {
        try
        {
            await InitCoreAsync();
        }
        catch
        {
            // A failed init must not leave the next run a victim: a half-started host
            // or compose stack keeps its ports and poisons later runs. Tear down
            // whatever exists (best effort), then surface the real failure.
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
        (_repoRoot, _sampleBin) = LocateSampleBin();
        // down first: a leftover stack would trip the free-port check below.
        await RunComposeAsync("down");
        SmokePorts.EnsureFreeFor("PowerBI");
        await RunComposeAsync("up", "-d");
        await WaitForStubAsync();

        StartSampleProcess();
        await WaitForSampleReadyAsync();
    }

    private void StartSampleProcess()
    {
        var psi = new ProcessStartInfo
        {
            FileName = "dotnet",
            WorkingDirectory = _sampleBin,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("exec");
        psi.ArgumentList.Add(Path.Combine(_sampleBin, "PowerBI.dll"));
        _sample = Process.Start(psi)
            ?? throw new InvalidOperationException("could not start the PowerBI host");
        _sample.OutputDataReceived += (_, e) => Append(e.Data);
        _sample.ErrorDataReceived += (_, e) => Append(e.Data);
        _sample.BeginOutputReadLine();
        _sample.BeginErrorReadLine();
    }

    // Restarts the sample host: its vendor session is cached in-process, so a
    // cell that counts sign-ins needs a cold gateway to hold its promise in
    // any execution order (resetting the stub journal alone cannot clear that
    // cache — it lives on the other side of the process boundary).
    public async Task RestartSampleAsync()
    {
        if (_sample is { } sample)
        {
            try
            {
                if (!sample.HasExited)
                {
                    sample.Kill(entireProcessTree: true);
                }

                await sample.WaitForExitAsync();
            }
            catch (InvalidOperationException)
            {
                // already gone
            }

            sample.Dispose();
            _sample = null;
        }

        StartSampleProcess();
        await WaitForSampleReadyAsync();
    }

    // Readiness: the keyless probe must reach the pipeline and be refused — that
    // proves the host is up AND enforcing, before any cell starts.
    private async Task WaitForSampleReadyAsync()
    {
        using var probe = new HttpClient();
        for (var attempt = 0; attempt < 30; attempt++)
        {
            if (_sample is not { } sample || sample.HasExited)
            {
                break;
            }

            try
            {
                var response = await probe.GetAsync($"{SampleUrl}/records");
                if ((int)response.StatusCode == 401)
                {
                    return;
                }
            }
            catch (HttpRequestException)
            {
                // still binding its sockets
            }

            await Task.Delay(1000);
        }

        var exited = _sample?.HasExited ?? true;
        throw new InvalidOperationException(
            $"the PowerBI host never served the expected 401 within 30 s " +
            $"(exited={exited}, " +
            $"exitCode={(exited ? _sample?.ExitCode.ToString() ?? "n/a" : "n/a")}).\n" +
            $"host output:\n{Tail()}");
    }

    // The gateway's records page. key == null sends no key header at all.
    public async Task<(int Status, string Body)> GetRecordsAsync(string? cursor, string? key)
    {
        var path = cursor is null ? "/records" : $"/records?cursor={cursor}";
        using var request = new HttpRequestMessage(HttpMethod.Get, path);
        if (key is not null)
        {
            request.Headers.Add("X-API-Key", key);
        }

        using var response = await Sample.SendAsync(request);
        return ((int)response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    // The Web.Contents ApiKeyName shape: the key travels as a query-string
    // parameter named api-key — the name this sample's caller configures with
    // QueryParameterName. The gateway honours it, then strips it before
    // forwarding; the vendor must never see it.
    public async Task<(int Status, string Body)> GetRecordsWithQueryKeyAsync(
        string? cursor, string key)
    {
        var query = cursor is null ? $"api-key={key}" : $"cursor={cursor}&api-key={key}";
        using var response = await Sample.GetAsync($"/records?{query}");
        return ((int)response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    // What the M query does: walk the cursor pages with a caller key, like
    // List.Generate in PowerBIReports.pq. Returns every page body, in order.
    public async Task<List<string>> WalkAllPagesAsync(string key)
    {
        var bodies = new List<string>();
        string? cursor = null;
        for (var guard = 0; guard < 5; guard++)
        {
            var (status, body) = await GetRecordsAsync(cursor, key);
            Assert.Equal(200, status);
            bodies.Add(body);
            using var page = JsonDocument.Parse(body);
            var more = page.RootElement.GetProperty("hasMore").GetBoolean();
            if (!more)
            {
                return bodies;
            }

            cursor = page.RootElement.GetProperty("nextCursor").GetString()
                ?? throw new InvalidOperationException("hasMore without nextCursor");
        }

        throw new InvalidOperationException(
            "the page walk hit the guard - the vendor never stopped paging");
    }

    public async Task ResetJournalAsync()
    {
        using var response = await StubAdmin.DeleteAsync("/__admin/requests");
        Assert.True(response.IsSuccessStatusCode, "resetting the stub journal failed");
    }

    // The vendor's recorded /records request URLs (path with query) — whether
    // a parameter arrived at all is a question only the vendor's own journal
    // can answer.
    public async Task<List<string>> JournalRecordUrlsAsync()
    {
        using var journal = JsonDocument.Parse(await StubAdmin.GetStringAsync("/__admin/requests"));
        var urls = new List<string>();
        foreach (var entry in journal.RootElement.GetProperty("requests").EnumerateArray())
        {
            var url = entry.GetProperty("request").GetProperty("url").GetString() ?? "";
            if (url.StartsWith("/records", StringComparison.Ordinal))
            {
                urls.Add(url);
            }
        }

        return urls;
    }

    // The vendor's own record of what arrived: how many sign-ins and their
    // posted bodies, and for every /records call the Authorization value and
    // the set of header names.
    public async Task<(int Logins, List<string?> AuthorizationsAtRecords,
        List<HashSet<string>> HeadersAtRecords, List<string> LoginBodies)>
        VendorViewAsync()
    {
        using var journal = JsonDocument.Parse(await StubAdmin.GetStringAsync("/__admin/requests"));
        var logins = 0;
        var loginBodies = new List<string>();
        var auths = new List<string?>();
        var headers = new List<HashSet<string>>();
        foreach (var entry in journal.RootElement.GetProperty("requests").EnumerateArray())
        {
            var request = entry.GetProperty("request");
            var url = request.GetProperty("url").GetString() ?? "";
            if (url.StartsWith("/vendor/login", StringComparison.Ordinal))
            {
                logins++;
                loginBodies.Add(request.TryGetProperty("body", out var body)
                    ? body.GetString() ?? ""
                    : "");
            }
            else if (url.StartsWith("/records", StringComparison.Ordinal))
            {
                auths.Add(HeaderValue(request, "Authorization"));
                headers.Add(request.GetProperty("headers").EnumerateObject()
                    .Select(h => h.Name).ToHashSet(StringComparer.OrdinalIgnoreCase));
            }
        }

        return (logins, auths, headers, loginBodies);
    }
    // Total entries in the vendor journal - an empty count proves the gateway
    // refused before any vendor call.
    public async Task<int> JournalCountAsync()
    {
        using var journal = JsonDocument.Parse(await StubAdmin.GetStringAsync("/__admin/requests"));
        return journal.RootElement.GetProperty("requests").GetArrayLength();
    }

    public static string? HeaderValue(JsonElement request, string name)
    {
        foreach (var header in request.GetProperty("headers").EnumerateObject())
        {
            if (!header.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            return header.Value.ValueKind == JsonValueKind.Array
                ? header.Value.EnumerateArray().Select(v => v.GetString()).FirstOrDefault()
                : header.Value.GetString();
        }

        return null;
    }

    public async Task DisposeAsync()
    {
        if (_sample is not null)
        {
            try
            {
                _sample.Kill(entireProcessTree: true);
                await _sample.WaitForExitAsync();
            }
            catch (InvalidOperationException)
            {
                // already gone
            }

            _sample.Dispose();
        }

        Sample.Dispose();
        StubAdmin.Dispose();
        await RunComposeAsync("down");
    }

    private (string RepoRoot, string SampleBin) LocateSampleBin()
    {
        var own = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        var parts = own.Split(Path.DirectorySeparatorChar);
        var binIndex = Array.IndexOf(parts, "bin");
        if (binIndex < 3)
        {
            throw new InvalidOperationException($"unexpected test assembly location '{own}'");
        }

        var repoRoot = string.Join(Path.DirectorySeparatorChar, parts.Take(binIndex - 2));
        var sampleBin = Path.Combine(repoRoot, "samples", "PowerBI", "bin",
            parts[binIndex + 1], "net10.0");
        if (!File.Exists(Path.Combine(sampleBin, "PowerBI.dll")))
        {
            throw new InvalidOperationException(
                $"no built PowerBI host at '{sampleBin}' — build the sample first");
        }

        return (repoRoot, sampleBin);
    }

    private async Task RunComposeAsync(params string[] args)
    {
        var sampleDir = Path.Combine(_repoRoot, "samples", "PowerBI");
        var psi = new ProcessStartInfo { FileName = "docker", WorkingDirectory = sampleDir };
        psi.ArgumentList.Add("compose");
        psi.ArgumentList.Add("-f");
        psi.ArgumentList.Add(Path.Combine(sampleDir, "docker-compose.yml"));
        psi.ArgumentList.Add("-p");
        psi.ArgumentList.Add(ComposeProject.NameFor(_repoRoot));
        foreach (var arg in args)
        {
            psi.ArgumentList.Add(arg);
        }

        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException("could not run docker compose");
        var stdout = await process.StandardOutput.ReadToEndAsync();
        var stderr = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"docker compose {string.Join(' ', args)} failed " +
                $"(exit {process.ExitCode}): {stderr}{stdout}");
        }
    }

    private async Task WaitForStubAsync()
    {
        for (var attempt = 0; attempt < 30; attempt++)
        {
            try
            {
                using var ok = await StubAdmin.GetAsync("/__admin/mappings");
                if (ok.IsSuccessStatusCode)
                {
                    return;
                }
            }
            catch (HttpRequestException)
            {
                // container still starting
            }

            await Task.Delay(1000);
        }

        throw new InvalidOperationException("the WireMock stub never answered within 30 s");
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

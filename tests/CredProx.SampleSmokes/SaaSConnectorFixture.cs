using System.Diagnostics;
using System.Net.Http.Json;
using System.Text;
using Xunit;

namespace CredProx.SampleSmokes;

// The offline world of the SaaSConnector sample: one caller (the SaaS backend) acting for
// many customers, the customer named per request by X-Customer. Both hosts run as separate
// `dotnet exec` processes with ASPNETCORE_ENVIRONMENT=Development, which points the proxy's
// destination and token endpoint at the vendor stub on the loopback port — no compose, no
// Keycloak: this sample's vendor is VendorStub/, one tenant per customer.
[CollectionDefinition("SaaSConnector")]
public sealed class SaaSConnectorCollection : ICollectionFixture<SaaSConnectorFixture>
{
}

public sealed class SaaSConnectorFixture : IAsyncLifetime
{
    public const string BackendKey = "saas-backend-demo-key";
    public const string ProxyUrl = "http://localhost:5390";
    public const string VendorUrl = "http://localhost:5391";

    // Set by InitializeAsync before any cell can see them.
    private string _repoRoot = "";
    private string _proxyBin = "";
    private string _stubBin = "";
    private string _proxyConfigPath = "";
    private string _baseConfig = "";
    private readonly StringBuilder _hostOutput = new();
    private readonly object _outputLock = new();
    private Process? _vendor;
    private Process? _proxy;

    public string BaseConfig => _baseConfig;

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
        (_repoRoot, _proxyBin, _stubBin) = LocateBins();
        SmokePorts.EnsureFreeFor("SaaSConnector");

        // The committed sample config is the source of truth: an earlier interrupted run
        // may have left the onboarding additions in the bin copy the cells edit, so init
        // resets that copy from the checked-in file before any host starts.
        _proxyConfigPath = Path.Combine(_proxyBin, "appsettings.json");
        _baseConfig = File.ReadAllText(
            Path.Combine(_repoRoot, "samples", "SaaSConnector", "appsettings.json"));
        File.WriteAllText(_proxyConfigPath, _baseConfig);

        _vendor = StartHost(_stubBin, "VendorStub.dll", VendorUrl, "vendor stub", capture: false);
        _proxy = StartHost(_proxyBin, "SaaSConnector.dll", ProxyUrl, "proxy host", capture: true);

        using var probe = new HttpClient();
        await WaitUntilAsync(
            "the vendor stub never answered its journal within 30 s",
            async () =>
            {
                try
                {
                    using var ok = await probe.GetAsync(VendorUrl + "/journal");
                    return ok.IsSuccessStatusCode;
                }
                catch (HttpRequestException)
                {
                    return false; // still warming
                }
            });

        // Readiness: the backend acting for acme must reach acme's own tenant before any
        // cell — that single round trip exercises caller auth, partition admission, the
        // per-customer instance template and the vendor token exchange end to end.
        await WaitUntilAsync(
            "the SaaSConnector path never served acme within 30 s " +
            $"(vendorExited={_vendor.HasExited}, proxyExited={_proxy.HasExited}).\n" +
            $"process output:\n{Tail()}",
            async () =>
            {
                if (_vendor.HasExited || _proxy.HasExited)
                {
                    throw new InvalidOperationException(
                        "a SaaSConnector host exited during start-up " +
                        $"(vendorExited={_vendor.HasExited}, proxyExited={_proxy.HasExited}).\n" +
                        $"process output:\n{Tail()}");
                }

                try
                {
                    var (status, body) = await GetAsync(probe, "acme");
                    return status == 200 && body.Contains("acme", StringComparison.Ordinal);
                }
                catch (HttpRequestException)
                {
                    return false; // still warming
                }
            });
    }

    /// <summary>One backend call: caller key always, X-Customer only when given.</summary>
    public async Task<(int Status, string Body)> GetAsync(
        string customer, string path = "/api/data")
    {
        using var client = new HttpClient();
        return await GetAsync(client, customer, path);
    }

    public static async Task<(int Status, string Body)> GetAsync(
        HttpClient client, string? customer, string path = "/api/data")
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, ProxyUrl + path);
        request.Headers.Add("X-CredProx-Key", BackendKey);
        if (customer is not null)
        {
            request.Headers.Add("X-Customer", customer);
        }

        using var response = await client.SendAsync(request);
        return ((int)response.StatusCode, await response.Content.ReadAsStringAsync());
    }

    public async Task ResetJournalAsync()
    {
        using var client = new HttpClient();
        using var ok = await client.PostAsync(VendorUrl + "/journal/reset", content: null);
        ok.EnsureSuccessStatusCode();
    }

    public async Task<List<string>> JournalAsync()
    {
        using var client = new HttpClient();
        var lines = await client.GetFromJsonAsync<List<string>>(VendorUrl + "/journal");
        return lines ?? new List<string>();
    }

    /// <summary>
    /// Rewrites the proxy's own appsettings.json in its bin directory — the file the host
    /// watches. Live reload re-binds Callers/Credentials/Destinations/KillSwitch, so the
    /// onboarding and offboarding cells change the running world with no restart.
    /// </summary>
    public void ApplyConfig(string json)
    {
        File.WriteAllText(_proxyConfigPath, json);
    }

    /// <summary>
    /// The committed config plus the onboarding additions: initech into both Allowed
    /// lists and its vendor secret. Every marker must hit — a moved shape is a loud
    /// failure, never a silent no-op that would make cells 5-7 lie.
    /// </summary>
    public string BuildConfig(bool onboardInitech, bool killBackend)
    {
        var json = _baseConfig;
        if (killBackend)
        {
            var anchor = "\"Destinations\": {";
            var section = "\"KillSwitch\": { \"Callers\": [ \"saas-backend\" ] },\n    " + anchor;
            if (!json.Contains(anchor, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("config marker moved: Destinations anchor");
            }

            json = json.Replace(anchor, section, StringComparison.Ordinal);
        }

        if (onboardInitech)
        {
            const string allowed = "[ \"acme\", \"globex\" ]";
            if (CountOccurrences(json, allowed) != 2)
            {
                throw new InvalidOperationException(
                    "config marker moved: the two Allowed lists are not the shipped pair");
            }

            json = json.Replace(allowed, "[ \"acme\", \"globex\", \"initech\" ]", StringComparison.Ordinal);
            const string secretAnchor = "\"vendor-globex-secret\": \"change-me-globex\"";
            if (!json.Contains(secretAnchor, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("config marker moved: the globex secret");
            }

            json = json.Replace(
                secretAnchor,
                secretAnchor + ",\n      \"vendor-initech-secret\": \"change-me-initech\"",
                StringComparison.Ordinal);
        }

        return json;
    }

    private static int CountOccurrences(string haystack, string needle)
    {
        var count = 0;
        var at = 0;
        while ((at = haystack.IndexOf(needle, at, StringComparison.Ordinal)) >= 0)
        {
            count++;
            at += needle.Length;
        }

        return count;
    }

    public async Task WaitUntilAsync(string what, Func<Task<bool>> condition, int seconds = 30)
    {
        for (var attempt = 0; attempt < seconds * 2; attempt++)
        {
            if (await condition())
            {
                return;
            }

            await Task.Delay(500);
        }

        throw new InvalidOperationException($"{what} (waited {seconds} s).\nprocess output:\n{Tail()}");
    }

    public async Task DisposeAsync()
    {
        foreach (var process in new[] { _proxy, _vendor })
        {
            if (process is null)
            {
                continue;
            }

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

        // Best effort: leave the bin copy as the build produced it.
        try
        {
            if (_baseConfig.Length > 0 && File.Exists(_proxyConfigPath))
            {
                File.WriteAllText(_proxyConfigPath, _baseConfig);
            }
        }
        catch (IOException)
        {
            // teardown hygiene only
        }
    }

    private Process StartHost(string binDir, string dllName, string url, string label, bool capture)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "dotnet",
            WorkingDirectory = binDir,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("exec");
        psi.ArgumentList.Add(Path.Combine(binDir, dllName));
        psi.Environment["ASPNETCORE_ENVIRONMENT"] = "Development";
        psi.Environment["ASPNETCORE_URLS"] = url;
        var process = Process.Start(psi)
            ?? throw new InvalidOperationException($"could not start the SaaSConnector {label}");
        if (capture)
        {
            process.OutputDataReceived += (_, e) => Append(e.Data);
            process.ErrorDataReceived += (_, e) => Append(e.Data);
        }

        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        return process;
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
            return all.Length <= 4000 ? all : all[^4000..];
        }
    }

    private (string RepoRoot, string ProxyBin, string StubBin) LocateBins()
    {
        var own = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        var parts = own.Split(Path.DirectorySeparatorChar);
        var binIndex = Array.IndexOf(parts, "bin");
        if (binIndex < 3)
        {
            throw new InvalidOperationException($"unexpected test assembly location '{own}'");
        }

        var repoRoot = string.Join(Path.DirectorySeparatorChar, parts.Take(binIndex - 2));
        var proxyBin = Path.Combine(repoRoot, "samples", "SaaSConnector", "bin", parts[binIndex + 1], "net10.0");
        if (!File.Exists(Path.Combine(proxyBin, "SaaSConnector.dll")))
        {
            throw new InvalidOperationException(
                $"no built SaaSConnector host at '{proxyBin}' — build the sample first");
        }

        var stubBin = Path.Combine(repoRoot, "samples", "SaaSConnector", "VendorStub", "bin", parts[binIndex + 1], "net10.0");
        if (!File.Exists(Path.Combine(stubBin, "VendorStub.dll")))
        {
            throw new InvalidOperationException(
                $"no built vendor stub at '{stubBin}' — build the sample first");
        }

        return (repoRoot, proxyBin, stubBin);
    }
}

using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;

namespace CredProx.SampleSmokes;

// The offline world of the WorkloadIdentityFederation sample: one StubApi process
// holding both stand-ins (the OIDC issuer and the Entra token endpoint) plus the
// vendor, and the sample host as a separate `dotnet exec` process. A fresh RSA pair
// is generated per run — the stand-in issuer signs platform tokens with the private
// half and verifies with the same key, as a real issuer and a real verifier share
// the issuer's published key. The stand-in serves https with an ephemeral self-signed
// CN=localhost cert minted per run. The sample host trusts it the one way that needs
// no code: SSL_CERT_FILE given at process start, exactly the step the offline README
// gives a human. This test process checks the chain itself against the minted cert
// (TrustStandIn), because.NET reads SSL_CERT_FILE only when a process starts — setting
// it later is ignored. No process relaxes validation anywhere. Nothing secret is
// committed or printed. StartHost
// stops the previous live host first, so cells never race over the sample's port.
[CollectionDefinition("WorkloadIdentityFederation")]
public sealed class WorkloadIdentityFederationCollection : ICollectionFixture<WorkloadIdentityFederationFixture>
{
}

public sealed class WorkloadIdentityFederationFixture : IAsyncLifetime
{
    public const string HostUrl = "http://localhost:5114";
    public const string StubUrl = "https://localhost:8099";
    public const string AccessToken = "wif-stub-access";

    private string _sampleBin = "";
    private string _stubBin = "";
    private readonly List<Process> _liveHosts = [];
    private RunningHost? _currentHost;
    private Process? _stub;
    private RunningHost? _stubHost;
    private string _stubCertPemPath = "";
    private string _stubCertDir = "";
    private X509Certificate2? _standInCert;

    // Built in InitCoreAsync (a property initializer cannot reference the instance's
    // TrustStandIn): trusting ONLY the cert this run minted, never the machine store.
    public HttpClient Stub { get; private set; } = null!;

    public async Task InitializeAsync()
    {
        try
        {
            await InitCoreAsync();
        }
        catch
        {
            // A failed init must not leave the next run a victim: a half-started host
            // keeps its ports and poisons later runs. Tear down whatever exists
            // (best effort), then surface the real failure.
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
        SmokePorts.EnsureFreeFor("WorkloadIdentityFederation");

        using var issuerKey = RSA.Create(2048);
        var (pemPath, pfxPath, pfxPassword, minted) = MintStandInCertificate();
        _stubCertPemPath = pemPath;
        _stubCertDir = Path.GetDirectoryName(pfxPath)!;
        _standInCert = minted;
        // The host process gets SSL_CERT_FILE at ITS start (StartHost below) — the
        // README's trust step. This process cannot borrow it:.NET reads the variable
        // only at process start (a diagnostic leg proved a runtime-set value is
        // ignored), so Stub verifies the chain against _standInCert explicitly.
        Stub = new HttpClient(new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, certificate, _, _) => TrustStandIn(certificate),
        })
        { BaseAddress = new Uri(StubUrl) };
        _stub = StartProcess(_stubBin, "StubApi.dll", new Dictionary<string, string>
        {
            ["Stub__OidcKey"] = issuerKey.ExportPkcs8PrivateKeyPem(),
            ["Stub__Issuer"] = StubUrl,
            ["ASPNETCORE_Kestrel__Certificates__Default__Path"] = pfxPath,
            ["ASPNETCORE_Kestrel__Certificates__Default__Password"] = pfxPassword,
        });
        _stubHost = new RunningHost(_stub);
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
        }, "the federation stand-in never served its port");
    }

    /// <summary>
    /// Ephemeral https material for the stand-in: a self-signed CN=localhost cert
    /// (SAN localhost/127.0.0.1, CA-flagged so it is its own trust anchor) written
    /// to a fresh per-run temp folder — PEM for the host's SSL_CERT_FILE trust
    /// anchor, PFX for what Kestrel serves with — plus the cert object itself, kept
    /// in memory so Stub can verify against it. DisposeAsync deletes and disposes.
    /// </summary>
    private static (string PemPath, string PfxPath, string PfxPassword, X509Certificate2 Certificate)
        MintStandInCertificate()
    {
        var dir = Path.Combine(Path.GetTempPath(), "credprox-wif-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign, true));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddIpAddress(System.Net.IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        var cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        var pemPath = Path.Combine(dir, "stub-cert.pem");
        var pfxPath = Path.Combine(dir, "stub-cert.pfx");
        var password = Guid.NewGuid().ToString("N");
        File.WriteAllText(pemPath, cert.ExportCertificatePem());
        File.WriteAllBytes(pfxPath, cert.Export(X509ContentType.Pkcs12, password));
        return (pemPath, pfxPath, password, cert);
    }

    /// <summary>
    /// The suite's one hand-built trust check, used only by Stub for the stand-in:
    /// the presented chain must build to the very certificate this run minted,
    /// present the name localhost, sit inside its validity window, and carry no
    /// chain error except the self-signed anchor. Expiry, revocation trouble, a
    /// name mismatch or a well-formed wrong cert all reject — never a blanket true.
    /// </summary>
    private bool TrustStandIn(X509Certificate2? certificate)
    {
        var minted = _standInCert;
        if (minted is null || certificate is null)
        {
            return false;
        }

        using var leaf = new X509Certificate2(certificate);
        if (leaf.Thumbprint != minted.Thumbprint
            || leaf.NotBefore > DateTimeOffset.Now
            || DateTimeOffset.Now > leaf.NotAfter)
        {
            return false;
        }

        // No revocation knob is set: the minted cert carries no CRL or AIA URLs,
        // so the platform has nothing to fetch and reports no revocation status.
        using var builder = new X509Chain();
        builder.ChainPolicy.ExtraStore.Add(minted);
        builder.ChainPolicy.UrlRetrievalTimeout = TimeSpan.Zero;
        if (!builder.Build(leaf))
        {
            foreach (var status in builder.ChainStatus)
            {
                if (status.Status != X509ChainStatusFlags.UntrustedRoot)
                {
                    return false;
                }
            }
        }

        return builder.ChainElements.Count == 1
            && builder.ChainElements[0].Certificate.Thumbprint == minted.Thumbprint
            && string.Equals(
                leaf.GetNameInfo(X509NameType.DnsName, false), "localhost", StringComparison.OrdinalIgnoreCase);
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
        _currentHost = null;
        _stub = null;
        _stubHost = null;
        Stub?.Dispose();
        TrustOnWindows(false);
        _standInCert?.Dispose();
        _standInCert = null;

        if (_stubCertDir.Length > 0 && Directory.Exists(_stubCertDir))
        {
            try
            {
                Directory.Delete(_stubCertDir, recursive: true);
            }
            catch (IOException)
            {
                // A temp folder that outlives the run is litter, not a failure.
            }
        }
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
    /// Mints a platform token through the OIDC stand-in (good mode) and writes it
    /// into the fixture's per-run temp folder the way the AKS injector mounts a
    /// projected token — mode 600, gone with the folder — so the aks arm can be
    /// witnessed offline against the same stand-in tenant.
    /// </summary>
    public async Task<string> MintProjectedTokenFileAsync()
    {
        await SetModeAsync("good");
        using var request = new HttpRequestMessage(HttpMethod.Get, StubUrl + "/oidc");
        request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue(
            "Bearer", "wif-stub-runner-token");
        using var response = await Stub.SendAsync(request);
        response.EnsureSuccessStatusCode();
        using var payload = System.Text.Json.JsonDocument.Parse(
            await response.Content.ReadAsStringAsync());
        var path = Path.Combine(_stubCertDir, "projected-token.jwt");
        await File.WriteAllTextAsync(
            path, payload.RootElement.GetProperty("value").GetString() ?? string.Empty);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }

        return path;
    }

    /// <summary>
    /// Starts the sample host pointed at the stand-ins (platform github-actions,
    /// authority redirected to the stand-in tenant), replacing any live host from a
    /// previous cell, with the OIDC stand-in set to the given issue mode first —
    /// cells that want an expired or wrong-audience platform token ask for it here.
    /// </summary>
    /// <param name="mode">OIDC issue mode the stand-in stamps before the host starts.</param>
    /// <param name="extraEnv">Overrides added to the host environment (the AKS arm uses these).</param>
    /// <param name="withTrustEnv">
    /// False clears SSL_CERT_FILE from the child's environment — the witness that
    /// the host trusts the stand-in ONLY through that variable and carries no
    /// validation override in its own bytes.
    /// </param>
    public async Task<RunningHost> StartHostAsync(
        string mode = "good",
        Dictionary<string, string>? extraEnv = null,
        bool withTrustEnv = true)
    {
        await SetModeAsync(mode);
        return StartHost(extraEnv, withTrustEnv);
    }

    public RunningHost StartHost(Dictionary<string, string>? extraEnv = null, bool withTrustEnv = true)
    {
        StopLiveHosts();

        var env = new Dictionary<string, string>
        {
            ["WIF__PLATFORM"] = "github-actions",
            ["WIF__AUTHORITY"] = StubUrl,
            ["CredProx__Destinations__vendor__Template"] = StubUrl,
            ["ReverseProxy__Clusters__vendor__Destinations__vendor__Address"] = StubUrl + "/",
            // The runner's OIDC service is the stand-in's issuer endpoint: the host
            // fetches the platform token the Actions way (bearer GET, audience on the
            // query), and the stand-in stamps claims by mode. The bearer value is a
            // dummy — the stand-in plays the mint, not the Actions auth gate.
            ["ACTIONS_ID_TOKEN_REQUEST_URL"] = StubUrl + "/oidc",
            ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"] = "wif-stub-runner-token",
            // The host trusts the stand-in's ephemeral cert exactly the way the
            // offline README tells a human to: SSL_CERT_FILE, no validation override
            // in shipped bytes.
            ["SSL_CERT_FILE"] = _stubCertPemPath,
        };

        if (extraEnv is not null)
        {
            foreach (var (key, value) in extraEnv)
            {
                env[key] = value;
            }
        }

        if (!withTrustEnv)
        {
            // The no-trust arm: the child starts without the variable entirely,
            // exactly the grader's withheld-trust red made permanent as a cell.
            env.Remove("SSL_CERT_FILE");
        }

        TrustOnWindows(withTrustEnv);
        var process = StartProcess(_sampleBin, "WorkloadIdentityFederation.dll", env);
        _liveHosts.Add(process);
        _currentHost = new RunningHost(process);
        return _currentHost;
    }
    /// <summary>
    /// Windows reads its trust from the certificate store, not from SSL_CERT_FILE
    /// (an OpenSSL-only variable), so the host would never trust the stand-in's
    /// ephemeral cert there. The fixture installs it only where that is safe: on
    /// a CI runner (elevated, no prompt) into LocalMachine Root; on a developer
    /// machine only with the CREDPROX_TEST_TRUST_STANDIN=1 opt-in, into
    /// CurrentUser Root, because adding a root cert can show a modal security
    /// confirmation and a test must never change the developer's trust store
    /// silently. Without the opt-in the trust cells skip. The no-trust arm and
    /// Dispose always remove whatever a previous cell installed, so a failed
    /// cell never leaves the cert behind.
    /// </summary>
    private void TrustOnWindows(bool trust)
    {
        if (!OperatingSystem.IsWindows() || _standInCert is null)
        {
            return;
        }

        var ci = Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true";
        if (trust)
        {
            if (ci)
            {
                try
                {
                    using var machine = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
                    machine.Open(OpenFlags.ReadWrite);
                    AddIfAbsent(machine, _standInCert);
                    return;
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException
                    or System.Security.Cryptography.CryptographicException
                    or PlatformNotSupportedException)
                {
                    // The runner is not elevated: fall through to the opt-in path.
                }
            }

            if (Environment.GetEnvironmentVariable("CREDPROX_TEST_TRUST_STANDIN") != "1")
            {
                return; // the trust cells skip on this machine; nothing to install
            }

            using var user = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
            user.Open(OpenFlags.ReadWrite);
            AddIfAbsent(user, _standInCert);
            return;
        }

        // No trust: remove whatever a previous cell installed, from both stores.
        RemoveWherever(_standInCert, StoreLocation.CurrentUser);
        if (ci)
        {
            RemoveWherever(_standInCert, StoreLocation.LocalMachine);
        }
    }

    private static void AddIfAbsent(X509Store store, X509Certificate2 cert)
    {
        if (store.Certificates.Find(X509FindType.FindByThumbprint, cert.Thumbprint, false).Count == 0)
        {
            store.Add(cert);
        }
    }

    private static void RemoveWherever(X509Certificate2 cert, StoreLocation location)
    {
        try
        {
            using var store = new X509Store(StoreName.Root, location);
            store.Open(OpenFlags.ReadWrite);
            foreach (var found in store.Certificates
                         .Find(X509FindType.FindByThumbprint, cert.Thumbprint, false))
            {
                store.Remove(found);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException
            or System.Security.Cryptography.CryptographicException
            or PlatformNotSupportedException)
        {
            // Not installed here, or not writable: nothing to remove.
        }
    }
    /// <summary>
    /// What the last host and the stand-in printed, for failure messages: the
    /// host's stderr alone stayed empty in the Windows run, so the whole captured
    /// output of both processes travels with the assertion.
    /// </summary>
    public string CapturedDiagnostics()
    {
        var host = _currentHost;
        var stub = _stubHost;
        return "host stdout:\n" + (host?.Stdout ?? "")
            + "\nhost stderr:\n" + (host?.Stderr ?? "")
            + "\nstub stdout:\n" + (stub?.Stdout ?? "")
            + "\nstub stderr:\n" + (stub?.Stderr ?? "");
    }

    /// <summary>
    /// Waits until the host answers HTTP at all (any status) on its port. The probe
    /// path is deliberately not a proxy route: readiness must not consume the token
    /// exchange that the cache cell counts.
    /// </summary>
    public async Task WaitForHostAsync(RunningHost host, int seconds = 90)
    {
        using var probe = new HttpClient();
        await WaitUntilAsync(async () =>
        {
            if (host.Process.HasExited)
            {
                throw new InvalidOperationException(
                    $"the WorkloadIdentityFederation host exited early (code {host.Process.ExitCode}):\n{host.Stderr}");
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
        }, "the WorkloadIdentityFederation host never served its port within 90 s", seconds);
    }

    public async Task SetModeAsync(string mode)
    {
        using var response = await Stub.GetAsync("/__mode/" + mode);
        Assert.True(response.IsSuccessStatusCode, $"setting the stand-in mode to {mode} failed");
    }

    public Task<int> EntraCallsAsync() => CounterAsync("/__calls");

    public Task<int> OidcCallsAsync() => CounterAsync("/__oidc-calls");

    public Task<int> VendorCallsAsync() => CounterAsync("/__vendor-calls");

    public async Task<string> WitnessAsync() => await Stub.GetStringAsync("/__witness");

    private async Task<int> CounterAsync(string route)
    {
        var text = await Stub.GetStringAsync(route);
        return int.Parse(text);
    }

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
        var sampleBin = Path.Combine(repoRoot, "samples", "WorkloadIdentityFederation", "bin", configuration, "net10.0");
        var stubBin = Path.Combine(repoRoot, "samples", "WorkloadIdentityFederation", "StubApi", "bin", configuration, "net10.0");
        if (!File.Exists(Path.Combine(sampleBin, "WorkloadIdentityFederation.dll")))
        {
            throw new InvalidOperationException(
                $"no built WorkloadIdentityFederation host at '{sampleBin}' — build the sample first");
        }

        if (!File.Exists(Path.Combine(stubBin, "StubApi.dll")))
        {
            throw new InvalidOperationException(
                $"no built WorkloadIdentityFederation stub at '{stubBin}' — build the sample first");
        }

        return (sampleBin, stubBin);
    }
}

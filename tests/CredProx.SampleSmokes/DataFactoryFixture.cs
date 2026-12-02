using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace CredProx.SampleSmokes;

// The offline world of the Data Factory sample: the compose stand-ins (stub issuer,
// session vendor, mTLS vendor behind nginx), a signing key generated fresh in THIS
// process (the stub issuer learns only its public half), and the sample host as a
// separate `dotnet exec` process with ASPNETCORE_ENVIRONMENT=Development. Caller
// tokens are minted with the claims an Entra managed identity presents: the app ID
// URI as audience, appid/azp as the factory's client id, and app roles.
[CollectionDefinition("DataFactory")]
public sealed class DataFactoryCollection : ICollectionFixture<DataFactoryFixture>
{
}

public sealed class DataFactoryFixture : IAsyncLifetime
{
    public const string GeneratedKid = "demo-factory-generated-1";
    public const string SampleUrl = "http://localhost:5109";
    public const string IssuerUrl = "http://localhost:8107";
    public const string SessionAdminUrl = "http://localhost:8108";
    public const string MtlsApiAdminUrl = "http://localhost:8109";
    public const string MtlsFrontUrl = "https://localhost:8445";
    public const string Audience = "api://credprox-factory-demo";
    public const string FactoryClientId = "demo-factory-client";
    public const string SessionCredential = "sess-offline-0001";
    public const string MtlsAccessToken = "mtls-offline-token";
    public const string ClientCertSubject = "CN=factory-client-01";

    private string _repoRoot = "";
    private string _sampleBin = "";
    private readonly StringBuilder _hostOutput = new();
    private readonly object _outputLock = new();
    private Process? _sample;
    private RSA? _signingKey;

    public HttpClient Sample { get; } = new() { BaseAddress = new Uri(SampleUrl) };
    public HttpClient IssuerAdmin { get; } = new() { BaseAddress = new Uri(IssuerUrl) };
    public HttpClient SessionAdmin { get; } = new() { BaseAddress = new Uri(SessionAdminUrl) };
    public HttpClient MtlsApiAdmin { get; } = new() { BaseAddress = new Uri(MtlsApiAdminUrl) };

    // One wall-clock anchor for every token in the run, so freshness stays deterministic.
    public DateTimeOffset Now { get; private set; }

    public async Task InitializeAsync()
    {
        try
        {
            await InitCoreAsync();
        }
        catch
        {
            // A failed init must not poison the next run: tear the stack down best
            // effort, then surface the real failure.
            try
            {
                await DisposeAsync();
            }
            catch
            {
                // Cleanup failing is secondary to the init failure.
            }

            throw;
        }
    }

    private async Task InitCoreAsync()
    {
        (_repoRoot, _sampleBin) = LocateSampleBin();
        EnsureTestPki();
        Now = DateTimeOffset.UtcNow;

        // down first: a leftover stack would carry a stale request journal and a stale
        // public key into these cells.
        await RunComposeAsync("down");
        SmokePorts.EnsureFreeFor("DataFactory");
        await RunComposeAsync("up", "-d");
        await WaitForStubAsync(IssuerAdmin);
        await WaitForStubAsync(SessionAdmin);
        await WaitForStubAsync(MtlsApiAdmin);

        _signingKey = RSA.Create(2048);
        await RegisterPublicKeyAsync();

        // The working directory is the content root, and the content root must be the
        // sample dir: secrets.d and certs live there, not in the build output — the
        // same convention the ADP fixture uses for its certificate-present host.
        var psi = new ProcessStartInfo
        {
            FileName = "dotnet",
            WorkingDirectory = Path.Combine(_repoRoot, "samples", "DataFactory"),
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("exec");
        psi.ArgumentList.Add(Path.Combine(_sampleBin, "DataFactory.dll"));
        psi.Environment["ASPNETCORE_ENVIRONMENT"] = "Development";
        // The gateway talks https to the mTLS vendor whose cert the sample CA signed;
        // the same trust the offline demo README gives by hand.
        psi.Environment["SSL_CERT_FILE"] =
            Path.Combine(_repoRoot, "samples", "DataFactory", "certs", "ca.crt");
        _sample = Process.Start(psi)
            ?? throw new InvalidOperationException("could not start the Data Factory host");
        _sample.OutputDataReceived += (_, e) => Append(e.Data);
        _sample.ErrorDataReceived += (_, e) => Append(e.Data);
        _sample.BeginOutputReadLine();
        _sample.BeginErrorReadLine();

        // Readiness: an unauthenticated GET must reach the pipeline and be refused —
        // that proves the host is up AND enforcing before any cell starts.
        using var probe = new HttpClient();
        for (var attempt = 0; attempt < 30; attempt++)
        {
            if (_sample.HasExited)
            {
                break;
            }

            try
            {
                var response = await probe.GetAsync($"{SampleUrl}/records?page=1");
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

        throw new InvalidOperationException(
            $"the Data Factory host never served the expected 401 within 30 s " +
            $"(exited={_sample.HasExited}).\nhost output:\n{Tail()}");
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
        var sampleBin = Path.Combine(repoRoot, "samples", "DataFactory", "bin",
            parts[binIndex + 1], "net10.0");
        if (!File.Exists(Path.Combine(sampleBin, "DataFactory.dll")))
        {
            throw new InvalidOperationException(
                $"no built Data Factory host at '{sampleBin}' — build the sample first");
        }

        return (repoRoot, sampleBin);
    }

    // The compose stack mounts ./certs; generate-certs.sh is idempotent (CA and server
    // cert created once), so a run that finds no PKI writes one before `up`.
    private void EnsureTestPki()
    {
        var sampleDir = Path.Combine(_repoRoot, "samples", "DataFactory");
        if (File.Exists(Path.Combine(sampleDir, "certs", "ca.crt"))
            && File.Exists(Path.Combine(
                sampleDir, "secrets.d", "CredProx__Secrets__vendorClientCert")))
        {
            return;
        }

        var psi = new ProcessStartInfo
        {
            FileName = "bash",
            WorkingDirectory = sampleDir,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add("./generate-certs.sh");
        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException("could not run generate-certs.sh");
        var stdout = process.StandardOutput.ReadToEnd();
        var stderr = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            throw new InvalidOperationException(
                $"generate-certs.sh failed (exit {process.ExitCode}): {stderr}{stdout}");
        }
    }

    private async Task RunComposeAsync(params string[] args)
    {
        var sampleDir = Path.Combine(_repoRoot, "samples", "DataFactory");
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

    private static async Task WaitForStubAsync(HttpClient admin)
    {
        for (var attempt = 0; attempt < 30; attempt++)
        {
            try
            {
                if ((await admin.GetAsync("/__admin/mappings")).IsSuccessStatusCode)
                {
                    return;
                }
            }
            catch (HttpRequestException)
            {
                // the stub is still starting
            }

            await Task.Delay(1000);
        }

        throw new InvalidOperationException(
            $"stub at {admin.BaseAddress} never served __admin/mappings within 30 s");
    }

    public async Task<HttpResponseMessage> RegisterPublicKeyAsync()
    {
        var rsaPublic = _signingKey!.ExportParameters(includePrivateParameters: false);
        var publicJwk = new Dictionary<string, object>
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["alg"] = "RS256",
            ["kid"] = GeneratedKid,
            ["n"] = Base64UrlEncoder.Encode(rsaPublic.Modulus!),
            ["e"] = Base64UrlEncoder.Encode(rsaPublic.Exponent!),
        };
        return await IssuerAdmin.PostAsync(
            "/__admin/mappings",
            new StringContent(
                JsonSerializer.Serialize(new
                {
                    priority = 0,
                    request = new { method = "GET", urlPath = "/jwks" },
                    response = new
                    {
                        status = 200,
                        headers = new Dictionary<string, string>
                        {
                            ["Content-Type"] = "application/json",
                        },
                        jsonBody = new { keys = new[] { publicJwk } },
                    },
                }),
                Encoding.UTF8,
                "application/json"));
    }

    // A caller token shaped like a Data Factory managed-identity token: the app ID URI
    // as audience, appid AND azp as the factory's client id, app roles as an array.
    // Variants the refusals exercise: different audience, no roles, unknown client id.
    public string Issue(
        string? audience = null,
        string? clientId = null,
        object? roles = null)
    {
        var payload = new Dictionary<string, object>
        {
            ["iss"] = IssuerUrl,
            ["aud"] = audience ?? Audience,
            ["appid"] = clientId ?? FactoryClientId,
            ["azp"] = clientId ?? FactoryClientId,
            ["uti"] = Guid.NewGuid().ToString("N"),
            ["nbf"] = Now.AddMinutes(-1).ToUnixTimeSeconds(),
            ["exp"] = Now.AddMinutes(5).ToUnixTimeSeconds(),
            ["iat"] = Now.ToUnixTimeSeconds(),
        };
        if (roles is not null)
        {
            payload["roles"] = roles;
        }

        var credentials = new SigningCredentials(
            new RsaSecurityKey(_signingKey!) { KeyId = GeneratedKid },
            SecurityAlgorithms.RsaSha256);
        return new JsonWebTokenHandler()
            .CreateToken(JsonSerializer.Serialize(payload), credentials);
    }

    // A caller token admitted to BOTH vendor routes: the roles claim names operation
    // rules exactly, so it carries read-records and read-orders.
    public string ValidToken() => Issue(roles: new[] { "read-records", "read-orders" });

    // Walks the pagination rule Data Factory would apply: page 1, 2, 3 ... until the
    // vendor answers an empty items array. Returns every item id in arrival order.
    public async Task<List<string>> WalkPagesAsync(string path, string token)
    {
        var ids = new List<string>();
        for (var page = 1; ; page++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, $"{path}?page={page}");
            request.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
            using var response = await Sample.SendAsync(request);
            response.EnsureSuccessStatusCode();
            using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
            var items = body.RootElement.GetProperty("items");
            if (items.GetArrayLength() == 0)
            {
                return ids;
            }

            foreach (var item in items.EnumerateArray())
            {
                ids.Add(item.GetProperty("id").GetString()!);
            }
        }
    }

    // The vendor's own request journal: each entry carries the request headers the
    // vendor actually received, which is how the witness cells see behind the proxy.
    public async Task<List<(string Path, Dictionary<string, string> Headers)>>
        ReadJournalAsync(HttpClient admin)
    {
        using var doc = JsonDocument.Parse(await admin.GetStringAsync("/__admin/requests"));
        var entries = new List<(string, Dictionary<string, string>)>();
        foreach (var stub in doc.RootElement.GetProperty("requests").EnumerateArray())
        {
            var request = stub.GetProperty("request");
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (request.TryGetProperty("headers", out var headerMap))
            {
                foreach (var header in headerMap.EnumerateObject())
                {
                    headers[header.Name] = FirstHeaderValue(header.Value);
                }
            }

            entries.Add((request.GetProperty("url").GetString()!, headers));
        }

        return entries;
    }

    // WireMock has shipped the journal's per-header value in three shapes across
    // versions: a bare string, an array of values, and an object with a "values"
    // array. Accept whichever this server speaks; the witnesses read the first value.
    private static string FirstHeaderValue(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Array => value[0].GetString() ?? "",
        JsonValueKind.Object when value.TryGetProperty("values", out var values)
            => values[0].GetString() ?? "",
        _ => value.GetString() ?? "",
    };

    // The mTLS front against a caller that presents no certificate: nginx answers 400
    // after the handshake, or the transport dies refusing to carry the request. Either
    // way the vendor behind it must never serve data to a certificateless connection.
    public async Task<(int? Code, string? TransportFailure)> CertificatelessFrontAttemptAsync()
    {
        var handler = new SocketsHttpHandler
        {
            SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true },
        };
        using var client = new HttpClient(handler);
        try
        {
            using var response = await client.GetAsync(MtlsFrontUrl + "/orders?page=1");
            return ((int)response.StatusCode, null);
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException)
        {
            return (null, ex.GetType().Name);
        }
    }

    public string HostOutput()
    {
        lock (_outputLock)
        {
            return _hostOutput.ToString();
        }
    }

    // The last few dozen host lines - enough to diagnose a failed start without
    // pasting a whole run into the assertion message.
    private string Tail(int lines = 40)
    {
        var all = HostOutput().TrimEnd('\n').Split('\n');
        return string.Join('\n', all.Skip(Math.Max(0, all.Length - lines)));
    }

    private void Append(string? line)
    {
        if (line is not null)
        {
            lock (_outputLock)
            {
                _hostOutput.AppendLine(line);
            }
        }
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
                // already exited
            }

            _sample.Dispose();
        }

        await RunComposeAsync("down");
    }
}

# Testing on Windows

A hands-on checklist for trying CredProx on a Windows machine. Each step says what to run
and what you should see. CI runs the library's own test suites on `windows-latest` (the
`windows` job in `.github/workflows/ci.yml`); this page covers what CI cannot: a real
desktop, real editors, IIS, a Windows service, and your own sign-ins.

Run every command in PowerShell 7 (`pwsh`). Windows PowerShell 5.1 works for the scripts,
but the certificate one-liners below need .NET APIs that only PowerShell 7 has. Where a
step calls `curl.exe`, type the `.exe`: in Windows PowerShell 5.1, plain `curl` is an alias
for `Invoke-WebRequest`.

## 1. Prerequisites

| Install | Check | Expected |
|---|---|---|
| The .NET 10 SDK and the .NET 11 SDK ([download](https://dotnet.microsoft.com/download)) | `dotnet --list-sdks` | one `10.0.x` and one `11.0.x` line |
| Git for Windows | `git --version` | a version line |
| PowerShell 7 | `$PSVersionTable.PSVersion` | `7.x` |
| Optional: Docker Desktop, in Linux-containers mode, for the container samples | `docker info --format '{{.OSType}}'` | `linux` |

The repository's `.gitattributes` checks text files out with LF line endings, whatever
your `core.autocrlf` setting, so the tests read the same bytes as on Linux.

## 2. Running the suites

From a clone of the repository:

```powershell
git clone https://github.com/GravLabs/cred-prox.git
cd cred-prox
foreach ($p in 'CredProx.Abstractions', 'CredProx', 'CredProx.Identity', 'CredProx.Azure', 'CredProx.Operations', 'CredProx.Testing') {
    dotnet pack "src/$p" -c Release -o artifacts/packages
}
dotnet build CredProx.slnx -c Release
```

Expected: six `Successfully created package` lines (packing also checks API compatibility
against the last release), then `Build succeeded` with `0 Warning(s)` and `0 Error(s)`. The
packs come first because the samples in the solution restore CredProx from
`artifacts/packages`.

```powershell
foreach ($f in 'net10.0', 'net11.0') {
    foreach ($s in 'CredProx.Tests', 'CredProx.SecurityTests', 'CredProx.ConformanceTests') {
        dotnet test "tests/$s/$s.csproj" -f $f -c Release --no-build
    }
}
```

Expected: six `Passed!` summaries with `Failed: 0`. `CredProx.Tests` reports `Skipped: 1`
where Linux reports 0: the check of `scripts/live-credentials.sh`, which runs bash and reads
Unix file modes, is marked "Unix only".

The sample smokes each have a PowerShell script. These need no container:

```powershell
foreach ($s in 'AgentEgress', 'AiGateway', 'AzureContainerApps', 'AzureOpenAI', 'CustomPlugin', 'FoundryLocalAgent', 'FoundryLocalCloud', 'FoundryLocalGateway', 'GitHubApp', 'Google', 'HmacSigning', 'OpenAI', 'Pagination', 'SaaSConnector', 'SessionCookie', 'WorkloadIdentityFederation') {
    & "samples/$s/smoke.ps1"
}
```

Expected: a `Passed!` summary with `Failed: 0` for each sample. If a script will not start
because of the execution policy, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`
once, or call a script as `pwsh -File samples\Google\smoke.ps1`.
The WorkloadIdentityFederation smoke needs the stand-in IdP's self-signed certificate
trusted by the sample host, and Windows trusts only its certificate store
(`SSL_CERT_FILE` is an OpenSSL-only variable). On CI the test installs the minted
certificate into LocalMachine Root — the hosted runner is elevated and that store does
not prompt. On your machine the test never touches the store silently: set
`$env:CREDPROX_TEST_TRUST_STANDIN = '1'` and it adds the self-signed test certificate to
your user's root store for the run and removes it afterwards. Without the opt-in the seven
trust cells are reported skipped with that reason, and the fail-closed witness cell still
runs.

The other samples start containers: AgentTokens, CallerApiKey, LoginExchange,
MicrosoftGraph, OAuthKeycloak, Operations, PerCallerCredentials, PowerBI, QuickStart and
TokenExchange need Docker Desktop in Linux-containers mode; ADP, DataFactory and MutualTls
also run bash scripts and `openssl` to make their certificates, so run those three from WSL
or Linux. `CredProx.E2ETests` (Keycloak, nginx) is likewise a Linux run.

## 3. Consuming the published package

This builds the README quick start as a fresh project and grows it through the rest of the
page. In an empty folder:

```powershell
dotnet new web -n WinCheck
cd WinCheck
dotnet add package CredProx
dotnet add package CredProx.Identity
dotnet add package CredProx.Azure
dotnet add package Azure.Identity
dotnet add package Microsoft.Extensions.Hosting.WindowsServices
```

Steps 4 and 5 need CredProx 0.22.0 or later: `SigningCertificatePassword` and the
in-memory key on Windows arrive in 0.22.0. To try the packs from step 2 before a release
reaches nuget.org, add them as a package source first and add the CredProx packages with
`--prerelease`:

```powershell
dotnet new nugetconfig
dotnet nuget add source C:\path\to\cred-prox\artifacts\packages --name local --configfile nuget.config
dotnet add package CredProx --prerelease
dotnet add package CredProx.Identity --prerelease
dotnet add package CredProx.Azure --prerelease
```

Replace `Program.cs`:

```csharp
using Azure.Identity;
using Microsoft.Extensions.Hosting.WindowsServices;

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    // A Windows service starts in C:\Windows\System32; read appsettings.json beside the exe.
    ContentRootPath = WindowsServiceHelpers.IsWindowsService() ? AppContext.BaseDirectory : default,
});

// Key-per-file secrets: one file per secret, named CredProx__Secrets__<name>.
builder.Configuration.AddKeyPerFile(
    Path.Combine(builder.Environment.ContentRootPath, "secrets.d"), optional: true, reloadOnChange: true);

builder.Services.AddWindowsService();
builder.Services.AddCredProx(builder.Configuration)
    .AddIdentity()
    .AddAzure(new AzureCliCredential());
builder.Services.AddReverseProxy()
    .LoadFromConfig(builder.Configuration.GetSection("ReverseProxy"))
    .AddCredProx();

var app = builder.Build();
app.MapReverseProxy();
app.Run();
```

Replace `appsettings.json`. Every credential and route the later steps use is here; the
`echo` route is the README quick start.

```json
{
  "Logging": { "LogLevel": { "Default": "Information", "Microsoft.AspNetCore": "Warning" } },
  "CredProx": {
    "Credentials": {
      "echo-key": { "Type": "StaticKey", "Name": "X-API-Key", "Secret": "secret:echo-key" },
      "jwt-demo": {
        "Type": "JwtAssertion",
        "SigningCertificate": "secret:jwt-pfx",
        "SigningCertificatePassword": "secret:jwt-pfx-password",
        "Issuer": "credprox-windows-check",
        "Audience": "https://postman-echo.com/post",
        "TokenEndpoint": "https://postman-echo.com/post",
        "TokenField": "url"
      },
      "graph": { "Type": "TokenCredential", "Scope": "https://graph.microsoft.com/.default" }
    },
    "Connections": {
      "badssl": { "ClientCertificate": "secret:badssl-cert", "ClientCertificatePassword": "secret:badssl-cert-password" }
    },
    "Secrets": { "echo-key": "demo-key-1", "badssl-cert-password": "badssl.com" }
  },
  "ReverseProxy": {
    "Routes": {
      "echo": {
        "ClusterId": "echo",
        "Match": { "Path": "/echo/{**catch-all}" },
        "Transforms": [ { "PathRemovePrefix": "/echo" } ],
        "Metadata": { "CredProx.Credential": "echo-key" }
      },
      "jwt": {
        "ClusterId": "echo",
        "Match": { "Path": "/jwt/{**catch-all}" },
        "Transforms": [ { "PathRemovePrefix": "/jwt" } ],
        "Metadata": { "CredProx.Credential": "jwt-demo" }
      },
      "badssl": { "ClusterId": "badssl", "Match": { "Path": "/badssl/{**catch-all}" }, "Transforms": [ { "PathRemovePrefix": "/badssl" } ] },
      "graph": {
        "ClusterId": "graph",
        "Match": { "Path": "/graph/{**catch-all}" },
        "Transforms": [ { "PathRemovePrefix": "/graph" } ],
        "Metadata": { "CredProx.Credential": "graph" }
      }
    },
    "Clusters": {
      "echo": { "Destinations": { "echo": { "Address": "https://postman-echo.com/" } } },
      "badssl": {
        "Destinations": { "badssl": { "Address": "https://client.badssl.com/" } },
        "Metadata": { "CredProx.Connection": "badssl" }
      },
      "graph": { "Destinations": { "graph": { "Address": "https://graph.microsoft.com/" } } }
    }
  }
}
```

The JWT and mTLS secrets are not in the file: they go in `secrets.d`, one file per secret,
which the key-per-file provider reads. CredProx loads a connection's certificate at startup
and refuses to start without it, so make them before the first run:

```powershell
# A throwaway JWT signing certificate in a password-protected PFX. CreateSelfSigned keeps
# its key in memory, so this writes no key file.
$rsa = [System.Security.Cryptography.RSA]::Create(2048)
$req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
    'CN=credprox-jwt-check', $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
    [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
$cert = $req.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-1), [DateTimeOffset]::UtcNow.AddDays(30))
New-Item -ItemType Directory -Force secrets.d | Out-Null
Set-Content -NoNewline secrets.d\CredProx__Secrets__jwt-pfx ([Convert]::ToBase64String($cert.Export('Pfx', 'check-pass')))
Set-Content -NoNewline secrets.d\CredProx__Secrets__jwt-pfx-password 'check-pass'

# BadSSL's published client certificate: a PEM bundle with an encrypted key, password
# badssl.com.
curl.exe -s https://badssl.com/certs/badssl.com-client.pem -o secrets.d\CredProx__Secrets__badssl-cert

dotnet run -- --urls http://localhost:5080
```

In a second PowerShell window:

```powershell
curl.exe -s http://localhost:5080/echo/headers
```

Expected: `dotnet run` logs `Now listening on: http://localhost:5080`. The echoed headers
include `"x-api-key":"[redacted]"`: the key reached postman-echo, and response scrubbing
replaced it on the way back.

## 4. JwtAssertion with a password-protected PFX

`SigningCertificate` takes a base64 PKCS #12 (PFX) blob and `SigningCertificatePassword`
its password; both may be `secret:` references. On Windows CredProx loads the certificate
with `EphemeralKeySet`, so the private key stays in memory and no key file is written.

Stop the host (Ctrl+C). In the second window, record the key folders:

```powershell
$keyDirs = "$env:APPDATA\Microsoft\Crypto\RSA", "$env:APPDATA\Microsoft\Crypto\Keys",
    "$env:ProgramData\Microsoft\Crypto\RSA\MachineKeys", "$env:ProgramData\Microsoft\Crypto\Keys"
function Get-KeyFiles {
    $keyDirs | Where-Object { Test-Path $_ } |
        ForEach-Object { Get-ChildItem $_ -Recurse -File -Force -ErrorAction SilentlyContinue } |
        Select-Object -ExpandProperty FullName
}
$before = Get-KeyFiles
```

Start the host again in the first window, then in the second:

```powershell
curl.exe -s http://localhost:5080/jwt/headers
Compare-Object @($before) @(Get-KeyFiles)
```

Expected:

- The echoed headers include `"authorization":"Bearer [redacted]"`. The postman-echo
  `/post` endpoint stands in for the token endpoint: CredProx signed an assertion with the
  PFX key, posted it there, and `"TokenField": "url"` takes the echoed URL as the token.
- `Compare-Object` prints nothing: no key file appeared in any of the four folders while
  the host held the key. A new file there would mean the key was persisted. (Run the
  comparison before step 5: a PFX client certificate does use the key store.)
- With a wrong `jwt-pfx-password` the call fails with a problem response, and the host log
  names the credential but never the password or the key.

## 5. mTLS client certificates

A connection's `ClientCertificate` takes a PEM bundle (certificate plus private key,
optionally an encrypted PKCS #8 key) or a base64 PFX; `ClientCertificatePassword` unlocks
either. [`client.badssl.com`](https://client.badssl.com/) answers 400 without a client
certificate and 200 with BadSSL's test certificate.

**PEM bundle, from the key-per-file secret** made in step 3. With the host running:

```powershell
curl.exe -s -o NUL -w "%{http_code}`n" http://localhost:5080/badssl/
curl.exe -s -o NUL -w "%{http_code}`n" https://client.badssl.com/
```

Expected: `200` through CredProx, which presented the certificate, and `400` straight to
BadSSL without one.

**PFX.** Stop the host. Convert the same certificate to a base64 PFX and pass it as an
environment variable, which overrides the file (the braces are needed because the name
contains `-`):

```powershell
$badssl = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromEncryptedPemFile(
    "$PWD\secrets.d\CredProx__Secrets__badssl-cert", 'badssl.com')
${env:CredProx__Secrets__badssl-cert} = [Convert]::ToBase64String($badssl.Export('Pfx', 'badssl.com'))
dotnet run -- --urls http://localhost:5080
```

Call `/badssl/` again. Expected: `200`. Then
`Remove-Item Env:\CredProx__Secrets__badssl-cert` and restart, to go back to the file.

Windows-specific to watch: the TLS stack (SChannel) needs a private key it can reach
through the Windows key store. Both shapes give `200`: the loader round-trips the
PEM-built certificate through PKCS#12 and re-imports it with the key in the user's key
store, so the PEM shape works exactly like the PFX shape. Unlike the JWT signing key,
which stays ephemeral, a client certificate's key — PEM or PFX — is held in the user's
key store while the connection's certificate is loaded, so a key file can exist under
`%APPDATA%\Microsoft\Crypto` while the host runs.

## 6. Config live reload and the completeness hold

CredProx rebuilds its credentials when `appsettings.json` changes and, while the file is
broken, keeps serving the last good configuration
([details](production.md#9-live-reload-and-the-completeness-hold)). Editors save
differently: some rewrite the file in place, others (Visual Studio among them) write a temp
file and swap it in, and the file watcher sees different events for each. Repeat this with
Notepad, VS Code and Visual Studio, with the host running from step 3 (`dotnet run` watches
the project folder's `appsettings.json`):

1. Change the `echo-key` credential's `"Name": "X-API-Key"` to `"X-Other-Key"` and save.
   Then `curl.exe -s http://localhost:5080/echo/headers`.
   Expected: within a few seconds the echo shows `"x-other-key":"[redacted]"` and no
   `x-api-key`. No restart.
2. Break the JSON (delete the file's last `}`) and save.
   Expected: the host logs one Error, `Configuration file 'appsettings.json' failed to load
   with InvalidDataException: CredProx is holding registry rebinds and the secret
   snapshot; ...`. The call still returns `"x-other-key":"[redacted]"`: the last good
   configuration keeps serving. (If another configuration source reloads while the file is
   broken, a Warning for the episode and `CredProx holds the YARP route table` follow.)
3. Restore the `}`, change the name back to `X-API-Key` and save.
   Expected: `CredProx credentials rebound after a configuration change.` in the log, and
   the echo shows `"x-api-key":"[redacted]"` again.

If no reload ever happens for one editor, note which one and whether the file is on a
network share or a synced folder (OneDrive): the .NET file watcher can miss changes there,
and `DOTNET_USE_POLLING_FILE_WATCHER=1` is the workaround.

## 7. Hosting

### Plain Kestrel

```powershell
dotnet publish -c Release -o C:\credprox-check
Copy-Item -Recurse secrets.d C:\credprox-check\
cd C:\credprox-check
.\WinCheck.exe --urls http://localhost:5080
```

Expected: `Now listening on: http://localhost:5080`, and step 3's `curl.exe` call gives
the same echo. Run the exe from its own folder: outside a service, the content root (where
`appsettings.json` and `secrets.d` are read) is the current directory.

### IIS, in-process

1. Turn on IIS (Windows Features, "Internet Information Services") and install the
   ASP.NET Core Hosting Bundle for .NET 10 (and for .NET 11 if you target it).
2. In IIS Manager, add a site with physical path `C:\credprox-check` and port 8080. Set its
   application pool's .NET CLR version to "No Managed Code".
3. Give the pool's identity read access to the folder:
   `icacls C:\credprox-check /grant "IIS AppPool\<pool name>:(OI)(CI)RX"`.
4. `curl.exe -s http://localhost:8080/echo/headers`.

Expected: the same echo. `dotnet publish` wrote a `web.config` with
`hostingModel="inprocess"`, so the app runs inside `w3wp.exe` (`Get-Process w3wp` shows it
and no `WinCheck` process exists). The secrets come from `C:\credprox-check\secrets.d`. If
a PFX client certificate fails to load under IIS, set the pool's "Load User Profile" to
`True`: a PFX key needs a user key store.

### Windows service

```powershell
New-Service -Name CredProxCheck -BinaryPathName '"C:\credprox-check\WinCheck.exe" --urls http://localhost:5081'
Start-Service CredProxCheck
curl.exe -s http://localhost:5081/echo/headers
Stop-Service CredProxCheck
sc.exe delete CredProxCheck
```

Run these in an elevated window. Expected: `Start-Service` returns without error,
`Get-Service CredProxCheck` shows `Running`, and the call gives the same echo: the service
found `appsettings.json` and `secrets.d` beside the exe, not in `C:\Windows\System32`. The
service runs as LocalSystem, which has no Azure CLI sign-in, so skip step 9 here.

## 8. Key-per-file secrets and CRLF PEM files

Secrets can live in a folder, one file per secret, named `CredProx__Secrets__<name>` with
no extension; the JWT and mTLS secrets from step 3 already do. Back in the project folder,
check the Windows-specific traps with the `echo-key` secret:

1. Stop the host and delete `"echo-key": "demo-key-1"` from `Secrets` in `appsettings.json`.
   In Notepad, type `demo-key-2` and save it as `secrets.d\CredProx__Secrets__echo-key`, with
   "Save as type" set to "All files" (otherwise Notepad adds `.txt`). Start the host and call
   `/echo/headers`.
   Expected: `"x-api-key":"[redacted]"`. If the file got an extension, startup fails with
   `The secret reference 'secret:echo-key' does not resolve.` Turn on "File name
   extensions" in Explorer to see it.
2. The key-per-file provider strips one trailing line break of the platform's kind, which
   on Windows is CRLF; a value ending in a bare LF keeps it. Write one:
   `[IO.File]::WriteAllText("$PWD\secrets.d\CredProx__Secrets__echo-key", "demo-key-3`n")`,
   wait two seconds and call `/echo/headers`.
   Expected: `502` with `credprox.credential_unavailable`, and the log warns that the
   credential `'echo-key' could not be placed on the outbound request (ArgumentException)`:
   a line break cannot go in a header. Rewrite it without one
   (`Set-Content -NoNewline secrets.d\CredProx__Secrets__echo-key 'demo-key-3'`) and the
   next call is `200` again, with no restart.
3. PEM with CRLF line endings: convert the step 5 bundle and call again.

   ```powershell
   $pem = Get-Content -Raw secrets.d\CredProx__Secrets__badssl-cert
   Set-Content -NoNewline -Path secrets.d\CredProx__Secrets__badssl-cert -Value ($pem -replace "`r?`n", "`r`n")
   curl.exe -s -o NUL -w "%{http_code}`n" http://localhost:5080/badssl/
   ```

   Expected: `200`. PEM parsing accepts CRLF and LF alike; the test suite covers CRLF PEM
   for the client certificate and the JWT signing key too.

## 9. The Azure credential type

The `TokenCredential` type takes its token from the Azure SDK credential passed to
`.AddAzure(...)`. `Program.cs` above passes `new AzureCliCredential()`.

1. `az login`, then start the host and call
   `curl.exe -s http://localhost:5080/graph/v1.0/me`.
   Expected: `200` with your Microsoft Graph profile (`displayName`, `userPrincipalName`).
   After `az logout` and a host restart (the token is cached until it expires), the call
   fails with a problem response instead of reaching Graph without a token.
2. Visual Studio sign-in: replace `new AzureCliCredential()` with
   `new VisualStudioCredential()`, sign in under Tools > Options > Azure Service
   Authentication, and call again. Expected: the same `200`.

## What to report

For any step that does not match its expected result, note the step, the Windows version
(`winver`), `dotnet --info`, and the host's log lines. The log names keys, files and
credentials but never secret values, so it is safe to share.

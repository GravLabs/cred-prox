# Consumer compatibility

This page says which frameworks the CredProx packages support and how they behave in
consumer projects you build yourself. Each result comes from a separate scratch
project that references only the packed packages: no project references, and none of
the repository's `Directory.*.props` or `NuGet.Config`. The page also lists what is
not claimed.

Re-run everything with:

```bash
bash scripts/consumer-compat.sh            # all cells
bash scripts/consumer-compat.sh web drift  # selected cells
```

The script needs the .NET 10 SDK and Docker. Each cell writes its own
`NuGet.config` that clears all sources and adds one source pointing at
`artifacts/packages`, so a run measures exactly the packages built from that checkout.
Scratch projects go to `artifacts/consumer-compat/` (override with the `M32_SCRATCH`
environment variable). Each run uses its own `NUGET_PACKAGES` cache and clears the HTTP
cache.

The matrix below is the last full run, against **CredProx 0.15.0** on linux-x64 with
.NET SDK 10.0: all cells passed, with cold caches. Every cell checks the credential
contract end to end: the caller sees `[redacted]` where the credential would echo,
and the vendor stand-in's request journal shows the real credential arrived.

## Results matrix

| Cell | Scenario | Result | Notes |
| --- | --- | --- | --- |
| web | minimal ASP.NET Core web app, one `AddCredProx(config)` entry + chained add-ons, no-arg `.AddCredProx()` on the proxy, config-loaded YARP route | pass | warning-clean under `-warnaserror`, no suppression needed |
| webapi | `dotnet new webapi` + controllers, CredProx route alongside them | pass | controllers keep working; run with `--no-launch-profile` or the profile's port overrides `ASPNETCORE_URLS` |
| auth | app with ASP.NET authentication + custom middleware in front of the proxy | pass | mount `MapReverseProxy` after `UseAuthentication`/`UseAuthorization`; middleware-set headers reach the upstream through the proxy |
| container | `dotnet publish /t:PublishContainer` + `docker run` | pass | tag gotcha: `ContainerImageTag` is tag-only (`CONTAINER2007`); the repo name goes in `ContainerImageName` |
| net8 | class library targeting `net8.0` adds the package | refuses, as designed | exact text below |
| net9 | class library targeting `net9.0` adds the package | refuses, as designed | exact text below |
| drift | CPM + `-warnaserror`: CredProx, CredProx.Azure, `Yarp.ReverseProxy` 2.3.0, `Azure.Identity` 1.17.0 as central pins | pass | no `NU1605`; `Azure.Core` converges to a single 1.49.0 for both consumers — see drift notes |
| testing | xunit consumer project running `CredentialProviderConformanceTests<TProvider,TOptions>` | pass | needs `NoWarn` of `CREDPROX001` (the suite is `[Experimental]`) |
| trim | web app `PublishTrimmed` self-contained; console `PublishAot` | measured, **not supported** | see trimming section |
| keys | minimal web app adding `CredProx`; caller keys are core and config-driven | pass | valid key 200, missing/wrong key 401, key value never reaches upstream |
| keytokens | as `keys` plus `CredProx.Identity` | pass | core caller keys and the Identity caller-token package coexist; key path green (token path not exercised) |
| hmac | web app adding `CredProx`, an `Hmac` credential in config, signed request against WireMock | pass | an independent verifier accepted the signature; an over-cap body answered 413 |
| loginexchange | web app adding `CredProx`, a `LoginExchange` credential in config, against a stand-in login | pass | login session attached; blocked partition refused before any vendor call |
| oauth | web app adding `CredProx` + `CredProx.Identity`, token endpoint against WireMock | pass | bearer attached from the token endpoint; refused client answered 502 without reaching upstream |
| operations | web app adding `CredProx.Operations` (throttle + resilience + health from the package) | pass | credential attached through the pipeline; health probes report Healthy |

## Framework support

The packages target `net10.0` and `net11.0`. An application on .NET 10 or .NET 11 gets
the build for its framework. Older frameworks fail at restore with `NU1202`, for
example:

```text
error NU1202: Package CredProx <version> is not compatible with net8.0 (.NETCoreApp,Version=v8.0). Package CredProx <version> supports:
  - net10.0 (.NETCoreApp,Version=v10.0)
  - net11.0 (.NETCoreApp,Version=v11.0)
```

The same applies to `net9.0` and to the other five packages. This is intentional: the
credential pipeline uses .NET 10 APIs, and a refusal at restore is better than a
failure at run time. The `net8` and `net9` cells in the matrix check this refusal.

## Dependency drift

For a central-package-management consumer that treats warnings as errors, two
hygiene diagnostics fire before any conflict ever appears:

- `NU1507` — CPM refuses more than one package source unless sources are
  **mapped by key**. With a private CredProx feed plus nuget.org, the documented
  fix is a project-level `NuGet.config` mapping patterns to source keys; the
  keys come from the inherited configuration, so no URL ever enters the
  project:

  ```xml
  <configuration>
    <packageSourceMapping>
      <packageSource key="nuget.org"><package pattern="*" /></packageSource>
      <packageSource key="credprox"><package pattern="CredProx*" /></packageSource>
    </packageSourceMapping>
  </configuration>
  ```

- `NU1510` — on the net10 web SDK, explicit `PackageReference`s to
  `Microsoft.Extensions.*` packages that the framework already provides are
  flagged as unnecessary (transitive package pruning). Don't pin them
  explicitly; let the shared framework resolve them.

With those resolved, a drift project pinning `Yarp.ReverseProxy` 2.3.0 and
`Azure.Identity` 1.17.0 as central packages restores and builds warning-free.
The Azure.Core collision the Azure package is most likely to cause resolves
cleanly: `dotnet nuget why` shows a single `Azure.Core (v1.49.0)` reached
through both `Azure.Identity` and `CredProx.Azure`, and no downgrade diagnostic
(`NU1605`) appears.

## CredProx.Testing from the outside

A consumer test project can verify its own `ICredentialProvider` implementation
against the same contract suite CredProx's built-ins pass:

- derive from `CredentialProviderConformanceTests<TProvider, TOptions>`;
- implement `CredentialTypeName`, `CredentialConfig` (keys relative to
  `CredProx:Credentials:conformance`, including `Type`) and `SecretValues`;
  override `SecretConfig` when the fixture secrets need values;
- the suite registers the provider type and a stub vendor HTTP pipeline
  (default 200 `{"access_token": …}`) automatically — a provider that logs in
  over HTTP drives it, e.g. via the `Failure_DoesNotLeakSecretValues` override;
- suppress exactly `CREDPROX001` (`NoWarn`) — the suite is `[Experimental]`
  like the plugin contract.

The whole matrix's `testing` cell is a working consumer example of this shape.

## Trimming and NativeAOT — not supported

Measured, and the answer is deliberately conservative:

- **Trimming:** a minimal web app using CredProx publishes self-contained with
  `PublishTrimmed=true`, but the linker summary reports
  `Assembly 'CredProx' produced trim warnings` (`IL2104`, attributed to
  `CredProx.dll`). No warning-free claim exists; trim warnings are not
  individually attributed in this matrix. **Trimmed or single-file
  deployments are not supported.**
- **NativeAOT:** a console probe rooting the CredProx entry-point types
  (`PublishAot`, linux-x64) compiles to a native binary with zero IL
  diagnostics **for that root set**. That is one probe against five rooted
  entry-point types (`CredProxAuth`, `CredProxMetadata`, `CredProxBuilder`,
  `CredProxBuilderExtensions`, `CredProxReverseProxyBuilderExtensions`) —
  not a whole-product claim. **NativeAOT is not supported.**

## Consumer-visible API notes

- The setup, `AddCredProx(builder.Configuration)` with one chained call per add-on
  package plus `AddReverseProxy().…AddCredProx()`, builds without warnings under
  `-warnaserror` and needs no suppression
  ([ADR-0007](adr/0007-six-packages-one-entry-point.md)).
- Individual `[Experimental(CREDPROX001)]` surfaces — the conformance suite,
  and direct `typeof`/reflection on annotated marker types — require
  suppressing exactly `CREDPROX001`. Do not blanket-suppress.

## Not covered by this matrix

The library's own test suites run on Windows in CI; for a hands-on Windows check of a
consumer host, see [Testing on Windows](testing-on-windows.md).

Windows and non-x64 targets; `net11.0` consumers (the cells build `net10.0`
projects); frameworks before .NET 10 (refused at restore, above); Blazor, gRPC and WebSocket proxy shapes; trimming/AOT
beyond the probes above (and the probes are entry-point-rooted, not full-API);
runtime behaviour of trimmed CredProx (not attempted — unsupported);
upgrade-drift between CredProx versions (matrix runs one published version at
a time).

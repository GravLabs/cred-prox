# AGENTS.md — working on this repository

This file is for coding agents working ON CredProx, not on it as a library. Users
want [llms.txt](llms.txt) and [llms-full.txt](llms-full.txt); this file is the
repository's own map.

## What this is

CredProx is a .NET library and reverse-proxy layer: six packages (CredProx,
CredProx.Abstractions, CredProx.AI, CredProx.Azure, CredProx.Identity, CredProx.Operations,
CredProx.Testing) built from the projects under `src/`. It targets net10.0 and
net11.0; nothing runs on net8.0.

## Where things live

- `src/` — the six projects. `CredProx` is the proxy core; `CredProx.Abstractions`
  the interfaces; `CredProx.Identity` the credential types; `CredProx.Azure` the
  Azure credential; `CredProx.Operations` throttling, resilience, health, metering;
  `CredProx.AI` usage readers, model allow-lists, key pools;
  `CredProx.Testing` the conformance suites.
- `tests/` — the test projects: `CredProx.Tests` (the unit and integration tests for
  every source project), `CredProx.SecurityTests`, `CredProx.ConformanceTests`,
  `CredProx.E2ETests` (containers: Keycloak, nginx mTLS), `CredProx.SampleSmokes`,
  `CredProx.LoadTests` and `CredProx.Fuzz` (nightly), `CredProx.Benchmarks`, and
  `CredProx.LiveTests` (real vendors; not run in CI).
- `docs/` — user documentation. `docs/reference/` is generated or checked (see
  gates); `docs/adr/` holds the architecture decision records; `docs/project/`
  holds internal project records.
- `build/` — the Python gates and generators: `config-reference.py`,
  `error-catalogue-check.py`, `llms-full.py`, `link-check.py`,
  `third-party-licences.py`, `coverage-gate.py`, `package-metadata-audit.py`.
- `samples/` — one runnable sample per scenario, each with its own README.
- `.github/workflows/` — CI (`ci.yml`), the nightly run, the NuGet publish.

## Build and test

```
dotnet restore CredProx.slnx
dotnet build CredProx.slnx --configuration Release
dotnet test CredProx.slnx --configuration Release
```

The solution file is `CredProx.slnx`. Tests run on both net10.0 and net11.0.

## Gates

CI (`.github/workflows/ci.yml`) fails on any of these; run them locally before handing
off a change:

- The solution builds in Release with warnings as errors, and the six packages pack.
- The vulnerable dependency scan:
  `dotnet list CredProx.slnx package --vulnerable --include-transitive`.
- The packed symbols and docs are clean: every `.snupkg` PDB carries the SourceLink
  URL and CI-mapped (`/_/`) paths and no builder home directory, and no packaged XML
  doc contains an internal queue row id. The package metadata audit also passes
  (`python3 build/package-metadata-audit.py artifacts/packages`), which catches a
  builder home path inside the shipped assemblies.
- The configuration reference is up to date: `python3 build/config-reference.py --check`.
- Every problem code in src is in the error catalogue and vice versa:
  `python3 build/error-catalogue-check.py`.
- `llms-full.txt` is up to date: `python3 build/llms-full.py --check`.
- Markdown links resolve: `python3 build/link-check.py`.
- `CredProx.Tests`, `CredProx.SecurityTests` and `CredProx.ConformanceTests` pass on
  net10.0 (with coverage) and net11.0, and the coverage gate passes
  (`build/coverage-gate.py`).
- The fuzz targets agree, and the soak host builds.
- `CredProx.E2ETests` pass against the containers.
- Every sample builds against the packed packages and its smoke passes, as do
  `CredProx.SampleSmokes`.

Not in CI: the third-party licence inventory and SBOM check
(`python3 build/third-party-licences.py --check --packs <dir>`) and the broader
disclosure scan of the release for internal identifiers are release-time gates; see
[PUBLISHING.md](PUBLISHING.md).

## Code standards

The standards the code follows are in [docs/code-standards.md](docs/code-standards.md).
Read it before changing code: naming, XML documentation, error shapes and the
problem-response conventions are all fixed there.

## Conventions that bite

- Problem responses carry a stable `credprox.*` code; every code lives in
  [docs/reference/errors.md](docs/reference/errors.md). The catalogue check only checks
  presence: it fails when a code in src is missing from the catalogue or the catalogue
  lists a code src no longer emits. Statuses, meanings and fixes are checked by review,
  not by the script.
- Configuration keys are reflected into
  [docs/reference/configuration.md](docs/reference/configuration.md) by
  `build/config-reference.py`; defaults and ranges come from the code, never typed
  by hand.
- Public documentation never names internal seats, row ids, decision ids, internal
  paths or people.
- Commit messages carry no AI attribution and no internal identifiers.
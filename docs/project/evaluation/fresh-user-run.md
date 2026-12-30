# Fresh-user documentation run — published 0.15.2 packages

Method: a new consumer on a machine that has the CredProx package feed declared in
its user-level NuGet config, a fresh `dotnet new web` project **outside the
repository**, and an empty NuGet package cache. Every snippet is pasted exactly as
printed — no added `using`s, no corrections. Steps that need a vendor account, a
live endpoint or a billable call are **deferred**, never simulated; nothing touches
the network except NuGet restore. Run date 2026-11-26, SDK/current machine.

## README.md — Quick start

| Step, as written | Result |
|---|---|
| `dotnet new web` | pass |
| `dotnet add package CredProx` | pass — 0.15.2 resolved into the empty cache |
| `dotnet add package CredProx.Identity` | pass — 0.15.2 |
| snippet + `appsettings.json` pasted verbatim, then build | pass — RC 0; the snippet compiles as printed (no `using` needed) |
| `dotnet run`, then `GET /` | pass — 200, no CredProx startup warnings; the placeholder `<tenant-id>` / `<app-client-id>` values are accepted at startup (they only matter when a token is minted) |
| "a request to `/graph/...` calls Microsoft Graph with the caller's token" | **deferred (live)** — needs a real tenant |

## docs/production.md

| Claim / step | Probe | Result |
|---|---|---|
| §3: anything unknown under `CredProx:` refuses startup, naming section, key and rule | `"BogusSection": {}` | pass — startup refuses with the section, key, rule and the known-key list |
| §3: the fixed-topology key list is complete | compare list vs runtime | **finding F-02** — `Metering` is missing from the list although the runtime accepts it (§4 documents it, and the startup validator's own known-key list enumerates it); fixed |
| §3: configuring `CredProx:Throttling` without `CredProx.Operations` fails startup naming the package | `"Throttling": { "PermitLimit": 100 }` | pass — refuses with: *"The 'CredProx:Throttling' section needs the CredProx.Operations package: install it and call .AddOperations()."* |
| (edge of §3, no claim made) | `"Throttling": {}` (empty section) | starts — an empty section is inert, i.e. not "configured"; the doc is silent on this and the wording "configuring" is compatible; noted, not a finding |
| §5: `CredProx:KillSwitch` has exactly two keys, both lists of ids | `"KillSwitch": { "Clusters": [], "Callers": [] }` | pass — starts and serves |
| §5: disabled caller → 503 `credprox.caller_disabled`, disabled cluster → 503 `credprox.vendor_disabled`; rebind without restart | — | **deferred (live)** — needs forwarded traffic |

## docs/upgrading.md

| Claim / step | Probe | Result |
|---|---|---|
| 0.12.0 item 1: the moved package ids are removed from the registry; a host that still references one cannot restore it on a clean machine | `dotnet add package CredProx.OAuth` on the fresh project | pass — refused: *"There are no versions available for the package 'CredProx.OAuth'."* (exit 1, project unchanged) |
| per-version migration items beyond id moves | — | not exercised this pass — they are compile-time migration guidance, verified only where the probes above touch the same shapes |

## samples — samples/README.md and the 22 samples

Run shape: every sample was copied **outside the repository** and run against the
published 0.15.2 packages. The only changes were the two F-03 names at the copy
root — a 0.15.2 pin in the copied `Directory.Packages.props` and a minimal
`Directory.Build.props` supplying `ImplicitUsings`. No sample project file was
edited, and all 22 samples restored and built (RC 0 each) — the 22nd, AgentTokens,
was missed by the original pass and measured into this same copy at the slice-2
fold (finding F-12). Offline runs use each
page's own stubs (WireMock / Keycloak / nginx images, or the local Foundry Local
server); every step needing a vendor account, live endpoint or billable call was
deferred, never simulated.

### samples/README.md

| Step, as written | Result |
|---|---|
| Restore and build the samples as written, outside a clone | **finding F-03** — the page documents only the contributor path (repo-local feed, version-less central `PackageReference`, repo `Directory.Build.props`): outside a clone, restore fails `NU1015` and the build `CS0103`. Fixed: the page now carries a published-package path (add `Version` + `ImplicitUsings`, restore from the feed) |

### QuickStart

| Step, as written | Result |
|---|---|
| The new published-package path: stub up, host run, `curl /echo/headers` | pass — `{"headers": { "X-API-Key": "[redacted]" }}`, and the stub journal shows `"X-API-Key" : "demo-static-key"` on the wire, so both halves (attach at the vendor, redact toward the caller) are proven |
| The Run-it expected body | **finding F-04** — it promised the plain key; the shipped default scrubbing redacts. Fixed to the measured output |
| The public `postman-echo.com` variant | **deferred (live)** |

### AiGateway

| Step, as written | Result |
|---|---|
| Run-it curl against the page's stub and dev gateway | pass — byte-equal `{"result":{"object":"chat.completion"},"stub_saw_authorization":"Bearer [redacted]"}`; the out-of-allow-list route answers 403 as claimed |

### SessionCookie

| Step, as written | Result |
|---|---|
| The documented body curl | pass — byte-equal, including `CRMSESSION=[redacted]` |

### AgentEgress

| Step, as written | Result |
|---|---|
| The documented body curl | pass — byte-equal, `Bearer [redacted]` |

### FoundryLocalGateway

| Step, as written | Result |
|---|---|
| Run against a local Foundry Local server (CPU, `127.0.0.1:5273`) | pass — 269 SSE events streamed through; the final usage-only event carries `choices:[]` and usage 10/267 exactly as the page describes |

### FoundryLocalCloud

| Step, as written | Result |
|---|---|
| "Run it offline" as written | **finding F-06** — broken two ways: `dotnet run --environment Development` does not select the environment (the flag takes `NAME=VALUE`), so the documented offline cloud call actually egressed to the real `api.anthropic.com` (401 with the page's throwaway demo key; nothing billable), and nothing on the page ever starts the stub, so a fresh reader's calls 502 either way. Fixed: env-var form plus the missing stub start |
| Re-run with `ASPNETCORE_ENVIRONMENT=Development` and the stub up | pass — local arm streams the canned completion with usage; cloud arm with the local key 403 `operation_not_allowed`; cloud arm with the dual key 200 through the stub (no egress); `credprox.usage.*` meters print per caller and route; the page's key hashes match |

### CustomPlugin

| Step, as written | Result |
|---|---|
| The Run-it export block | **finding F-07** — bash refuses the hyphenated config names (`CredProx__Credentials__vendor-session__…` → "not a valid identifier"), so the host cannot start configured as written. Fixed to an `env(1)` form carrying the same values |
| The Run-it curl with the fix | pass — `/vendor/echo` → `{"sessionId":"[redacted]"}` exactly as documented |

### HmacSigning

| Step, as written | Result |
|---|---|
| A consumer Run-it | **finding F-05** (disposition below) — the page has no consumer-runnable path; its only check is repo-bound |
| The claims, verified by running the host directly (it is its own verifier stub) | pass — `POST /api/verify` → 200 "signature valid"; a 47-byte body → 413 `body_too_large_to_sign`. Every claim is true; the page never says how a reader outside the repo can see them |

### GitHubApp

| Step, as written | Result |
|---|---|
| The Run-it export block | **finding F-07 again** (same hyphenated-export shape). Fixed the same way |
| The documented keyless behaviour | pass — the host starts without a key; the proxied call → 502 `credprox.credential_unavailable`, no egress, no key material in the log |
| The full happy path | the page states this needs the test cells' private stand-in — **F-05 shape**; the live-GitHub leg is **deferred (live)** |

### AzureOpenAI

| Step, as written | Result |
|---|---|
| The offline Run-it | **finding F-05** — the only offline route is the repo-bound `smoke.sh`. The offline story is nevertheless fully composable from the page's own stub (managed-identity token stub + `AZURE_POD_IDENTITY_AUTHORITY_HOST` + repointing both the destination template and the cluster address): chat call → 200 canned completion, the stub sees the Entra bearer and **no** api-key (the keyless promise, at the vendor), out-of-allow-list model → 403. True but undocumented |
| The live Azure legs | **deferred (live)** |

### FoundryLocalAgent

| Step, as written | Result |
|---|---|
| The documented split-view commands | pass — unauthenticated and forged-bearer model calls both 401 `caller_unauthenticated` (real OIDC validation, no bypass) |
| The full-loop claims (tool boundary, token budgets) | the page states these are smoke-only — its own declared limitation, not a gap |

### AzureContainerApps

| Step, as written | Result |
|---|---|
| The offline Run-it as written | pass — byte-equal `{"result":{"item":"acme-widget"},"saw_authorization":"Bearer [redacted]"}`; `/health` 200 unauthenticated; wrong and missing keys both 401 |
| The Dockerfile build + `az containerapp` deploy | **deferred (live)** |

### OAuthKeycloak

| Step, as written | Result |
|---|---|
| `docker compose build` as written | **finding F-08** (disposition below) — the `--build` step is the clone-and-pack path: it builds this sample's images with `context: ../..` and outside a clone fails at `COPY samples/nuget.config` (PerCallerCredentials and TokenExchange have the same build shape) |
| Runtime on published images (Keycloak container; host and API on the dev repoints) | pass — `/secrets` byte-equal `Bearer [redacted]`; `/seen` shows the raw JWT at the API; one login cached across two calls; after `/revoke` the caller still gets 200 with a new token (refresh-on-401) |
| "Hitting Keycloak directly with the same path returns 401" | **finding F-09** — that path answers 404; the 401 belongs to the protected API the previous sentence already names. Fixed |

### PerCallerCredentials

| Step, as written | Result |
|---|---|
| The documented run (Keycloak realm + per-caller credentials) | pass — each app reaches the stub with its own credential (byte-equal echoes); read-only caller GET 200 / POST 403; no key 401; the audit sink holds exactly the documented record shapes; caller key values appear nowhere in output. No defect |

### TokenExchange

| Step, as written | Result |
|---|---|
| The documented run with the API on the host | structural note — Keycloak pins its advertised issuer/token/jwks URLs to the container address, so a host-run API cannot fetch signing keys; the page itself designs around this (the verified API runs as a container). The host cell ran Keycloak with `KC_HOSTNAME` at the host port (verified via `openid-configuration`) instead |
| The claims | pass — per-user tokens at the vendor (`alice\|…`, `bob\|…`), direct inbound hit 401, keyless 401; exactly 2 token exchanges for 3 served requests (the per-user cache works); a forged inbound token 401s `inbound_token_invalid` without an exchange being attempted. No doc defect |

### CallerApiKey

| Step, as written | Result |
|---|---|
| The documented run as written | pass — keyless 401 byte-equal; demo key → "upstream received the request"; a wrong key is refused identically with no fragment of it echoed; the stub journal never sees the caller header (stripped before forwarding); the page's hash recipe reproduces exactly. No defect |

### Operations

| Step, as written | Result |
|---|---|
| `./load.sh` as documented | pass — RC 0, 10/10 asserts; the breaker transcript is byte-equal (`f1..f6: 500 500 500 500 503 503`, `vendor saw: 4 requests`) and the Retry-After pause is honoured |
| The rate-limit leg counts | pass — 12×200 / 18×429 against the README's illustrative 7×200 / 23×429; both satisfy the script's own thresholds (machine-timing variance). One README transcript line paraphrases rather than quotes the script's echo — noted, not a failed step |

### LoginExchange

| Step, as written | Result |
|---|---|
| The two Run-it expected blocks | **finding F-10** — they promised the caller sees the raw `sess-*-svc` session; the shipped scrubbing redacts it (the page's own Verify-it states the redaction). Fixed to the measured `[redacted]` output, plus the journal grep that proves the raw value at the stub |
| The mechanisms | pass — `prod` partition 400 `application/problem+json` before any vendor call (allow-list refuses first); login calls counted per partition: uat 1, staging 1, prod 0 — the per-partition session cache holds |

### MutualTls

| Step, as written | Result |
|---|---|
| The local variant main flow | pass — nginx echoes `CN=client-alpha` byte-equal: the key-per-file certificate is the one actually presented |
| The rotation walkthrough | **finding F-11** — fails as written: the sample's `AddKeyPerFile` call omits `reloadOnChange`, so the provider never watches the directory and the rotated bundle is never seen (measured: still alpha after 30 s of polling and 75 s idle past the connection keepalive). The lead ruled it a sample fault (samples ship no package): one-flag fix, and the literal walkthrough then rotates to `CN=client-beta` within 1 s with no restart; a new SampleSmokes cell locks the behaviour in, proved red against the old sample code |
| The BadSSL variant | **deferred (live)** |

### MicrosoftGraph

| Step, as written | Result |
|---|---|
| Placeholder run / no-style run | pass — both refuse startup naming exactly the missing keys and pointing at the README; layering a stray key onto the managed-identity style → `OptionsValidationException` naming the keys the active style owns |
| The offline claims (the page's own WireMock mappings) | pass — the caller sees `graph saw: Bearer [redacted]` while the stub journal holds the real token (the vendor knows it, the caller never does); one token exchange across three served requests (the app-token cache works) |
| The real Entra / managed-identity / Key Vault styles | **deferred (live)** |

### ADP

| Step, as written | Result |
|---|---|
| The offline run as written | pass — byte-equal `ADP stub received: Authorization = Bearer [redacted] \| client = CN=client-alpha`; the stub journal holds the raw bearer while the caller view never does; nginx names the client CN on both hops; the wire shape matches the page's pinned `wire-check.txt`; a POST to the GET-only route 404s as stated |
| The Key Vault rotation | pass — rotating the stub secret shows `client = CN=client-beta` about 2 s later in the same process (the page's 2 s reload interval); no `KeyVault__Uri` → fail-fast naming the key |
| The real-vendor style | **deferred (live)** |

### AgentTokens

| Step, as written | Result |
|---|---|
| Restore and build on the published-package path (the F-03 path) | **finding F-12** — the original pass missed this sample entirely: the repo has 22 sample directories, this record said 21 and named no AgentTokens, and the page's only offline check was repo-bound (the F-05 gap class), so no fresh user had ever run it. Folded at slice-2 review (option (a)): the same outside copy at the 0.15.2 pin restores and builds the host and `Agent` (RC 0) with no sample project file edited |
| The offline Run-it (added at the fold, the shape the three F-05 pages got) | pass — untokened `GET /docs/readme` answers 401; the consumer-minted RS256 token (throwaway `openssl` key, public half registered as the stub issuer's JWKS) validates against the issuer and the scripted chain runs to its end: `tool fetch_docs -> OK (HTTP 200)`, `tool github_meta -> refused: the proxy answered HTTP 403` as a tool error, final answer assembled, agent RC 0 |
| The real-Entra + Anthropic style | **deferred (live)** |

## Findings and dispositions

- **F-01** — no entry document links `docs/production.md` or `docs/upgrading.md`:
  neither README.md, samples/README.md nor CHANGELOG.md mentions them, so a fresh
  user following the entry docs never reaches the production or upgrade guides.
  Fixed in README.md (pointers after the package table) and CHANGELOG.md (pointer
  for upgraders); samples/README.md is left as-is — its reader is running samples,
  not deploying, and now reaches the guides through the core README.
- **F-02** — production.md §3 fixed-topology list omits `Metering`. Fixed by
  inserting it in the list.
- **F-03** — samples/README.md documents only the contributor restore path; a
  copy-outside reader cannot restore or build. Fixed with a published-package
  paragraph.
- **F-04** — QuickStart's Run-it body promised the unredacted key; the shipped
  default scrubbing redacts. Fixed to the measured output.
- **F-05** — three pages (HmacSigning, GitHubApp, AzureOpenAI) give a fresh user
  no runnable offline path: their only check is repo-bound. All their claims
  measured true when verified directly; the gap is the run steps, not the
  package. Disposition: propose a short consumer Run-it per page (the measured
  curl shape the other pages already use) rather than restructuring the verify
  stories unilaterally — routed to the architect at the scope-2 boundary.
- **F-06** — FoundryLocalCloud's "Run it offline" was broken two ways (the wrong
  env-selection flag silently sent the "offline" call to the real vendor, and no
  step ever started the stub). Fixed.
- **F-07** — the Run-it export blocks on CustomPlugin and GitHubApp use
  hyphenated config names bash refuses ("not a valid identifier"), so the host
  cannot start configured as written. Both fixed to an `env(1)` form.
- **F-08** — the `docker compose up --build` path on OAuthKeycloak,
  PerCallerCredentials and TokenExchange is the clone-and-pack path: their
  compose files build the sample's own proxy and stand-in images with
  `context: ../..`, so those steps need a repo clone and fail outside one
  (`COPY samples/nuget.config`, measured on OAuthKeycloak). The routing stated
  this family-wide first; the compose files show the other Docker pages run
  stock images against sample-folder volumes and need no tree — corrected here.
  Disposition (lead): docs-honesty — samples/README says it once, the three
  build pages say from a clone; Dockerfiles unchanged.
- **F-09** — OAuthKeycloak's protection check pointed at Keycloak (which answers
  404) instead of the protected API (which answers the promised 401). Fixed.
- **F-10** — LoginExchange's Run-it blocks promised raw session values that the
  shipped scrubbing redacts. Fixed to the measured output plus the stub-journal
  proof.
- **F-11** — the MutualTls sample's key-per-file provider never watched its
  directory (`reloadOnChange` omitted), so the README rotation walkthrough was
  dead on arrival. Ruled a sample fault (samples ship no package); one-flag fix
  plus a SampleSmokes rotation cell with a red witness against the old code.
  The library was exonerated: it picks up a rotated secret whenever the provider
  actually reloads.
- **F-12** — `samples/AgentTokens` was absent from this pass: this record's
  heading and tally said 21 samples while the repo has 22 sample directories, and
  the missing page's only offline check was repo-bound (F-05 class), so its
  claims had never been measured by a fresh user. The count also went out as
  22/22 in the work ledger with no AgentTokens unit behind it — corrected there
  by dated append, and every count in these records is now derived from the
  set-difference of the two lists, not from memory. Disposition (lead, slice-2
  review fold): run the page from this same copy on the published 0.15.2, add
  its section here and a consumer Run-it to the page, correct the counts above.

## Deferred to a live pass (slice 5)

- README: the `/graph` caller-token call end to end.
- production.md §5: the two 503 codes and configuration-reload rebind of the kill
  switch.
- Every vendor guide's live call (all 11, next scopes) and any sample step that
  needs a real vendor account.
- Sample legs named above: QuickStart's public `postman-echo.com` run;
  AzureContainerApps' `az containerapp` deploy; MutualTls' BadSSL variant;
  MicrosoftGraph's real Entra / managed-identity / Key Vault styles; ADP's
  real-vendor style; AzureOpenAI's live Azure leg; GitHubApp's live-GitHub leg;
  AgentTokens' real-Entra + Anthropic style.

# Live testing

Live tests run a shipped sample against the real vendor, to show that a configuration
works outside the offline stand-ins. They are opt-in: you run them from your own
machine, with your own accounts, and some of them cost money. They never run in CI or
in a plain `dotnet test CredProx.slnx`; the `tests/CredProx.LiveTests` project is kept
out of the solution, and a test fails the build if that changes.

## Running a live test

```bash
./scripts/live-run.sh <run>
```

| Run | Sample | What the run creates and removes | Billable |
|---|---|---|---|
| `githubapp` | GitHubApp | nothing | no |
| `aigateway` | AiGateway, pointed at Anthropic | nothing | no (the models list only) |
| `graph` | MicrosoftGraph | one Entra app registration with a 30-day secret | no |
| `agenttokens` | AgentTokens | three Entra app registrations with app roles and secrets | only with `CREDPROX_M53_BILLABLE=1` |
| `foundrylocal` | FoundryLocalAgent (and FoundryLocalCloud for the billable leg) | shares the agenttokens apps; needs a local model server | only with `CREDPROX_M54_BILLABLE=1` |
| `aca` | AzureContainerApps | a resource group with Key Vault, two identities, a Container Apps environment and a registry | yes, for the minutes it exists |
| `azureopenai` | AzureOpenAI | a resource group with an Azure OpenAI account and one small chat deployment | only with `CREDPROX_M52_BILLABLE=1` |
| `google` | Google | nothing | no |
| `openai` | OpenAI | nothing | only with `CREDPROX_M56_BILLABLE=1` (two small chat calls) |

The exit code is **0** for PASS, **1** for FAIL and **2** for SKIP or a refused run. The
PASS line names what was observed, for example the exchange count and the statuses of
the forwarded calls. It never contains an app id, installation id, token, caller key,
repository name, tenant id or subscription id.

### Safety rules

- **One vendor per run.** `scripts/live-run.sh` sets `CREDPROX_LIVE_VENDOR` for the
  run, and each live test runs only when it names its own vendor. A plain `dotnet test`
  of the live project skips every live test. An `aigateway` run also starts the
  GitHubApp sample against its local stand-in for shared offline checks; that makes no
  GitHub calls.
- **A run deletes what it creates, and checks.** The Entra runs
  (`scripts/live-graph-app.sh`, `scripts/live-agenttokens-app.sh`) and the Azure runs
  (`scripts/live-m46-aca.sh`, `scripts/live-m52-aoai.sh`) delete everything they
  created on every exit path, including failures. Then they read back that nothing is
  left: no app registrations, service principals, app-role values, role assignments,
  resource group or soft-deleted account. Any leftover fails the run.
- **Run-created secrets never leave a mode-600 scratch file.** They are piped there
  directly and never printed.
- **A run never touches resources it did not create.** The `azureopenai` run refuses to
  start if its fixed resource-group name already exists, and its destroy step deletes
  only the group its own scratch file recorded. If a group of that name is left over
  from an interrupted run, check that it holds only `credprox-m52` resources and delete
  it yourself. The run creates its account name (`credprox-m52-<6 hex>`) itself,
  because account names are global.
- **`agenttokens` and `foundrylocal` cannot run at the same time.** They share one
  lifecycle script and scratch directory; the create step refuses while the other
  run's scratch exists.
- **The `aca` run is driven by its script.** The app has internal ingress only, so no
  test process can reach it. The script deploys, runs an in-cluster check job and
  reads the job's result. Offline tests cover the same checks against a canned `az`
  and on loopback.
- **A leak scan runs over every log.** The runner and the tests scan the host log and
  the test output for every loaded secret, every run-created secret and token shapes.
  A match fails the run and names the kind of secret, never its value.

Only the person who owns the accounts should run the live legs: every create, deploy
and destroy step acts on real accounts and may bill them. Anyone can run the offline
legs (see the last section).

## Secrets: one central file, mode 600

Every live run reads one file on your machine: `~/.config/credprox-live/live.env`,
with mode **exactly 600** (the runner refuses any other mode). It holds `KEY=VALUE`
lines and `#` comments. Never commit this file or paste it anywhere. The variables:

| Variable | Vendor(s) | What it is |
|---|---|---|
| `APP_ID` | githubapp | your GitHub App's numeric App id |
| `INSTALLATION_ID` | githubapp | numeric installation id of the App on your org/repos |
| `PRIVATE_KEY_BASE64` | githubapp | the App's private-key PEM, base64 on one line |
| `ANTHROPIC_API_KEY` | aigateway, agenttokens, foundrylocal | an Anthropic API key (starts with `sk-ant-`) |
| `CREDPROX_M53_BILLABLE` | agenttokens | set to `1` to run the billable agent cell; absent or any other value skips it |
| `CREDPROX_M54_BILLABLE` | foundrylocal | set to `1` to run the billable cloud-leg cell (one tiny Anthropic messages call through the local-plus-cloud sample); absent or any other value skips it |
| `TENANT_ID` | graph, agenttokens, foundrylocal, aca | your Entra tenant id (a GUID) — one value, shared |
| `FOUNDRY_LOCAL_MODEL` | foundrylocal | OPTIONAL: the model id the run must use. The preflight validates it with one tiny chat before anything is created and exports exactly it to the live cell; absent, the default comes from the sample's own appsettings (`FoundryLocal:Model`) and is validated the same way |
| `AZURE_OPENAI_LOCATION` | azureopenai | the Azure region the run creates its one-run resource in (e.g. `swedencentral`) — a name, not a secret |
| `AZURE_OPENAI_MODEL` | azureopenai | the chat model the run deploys (e.g. `gpt-4o`) |
| `AZURE_OPENAI_MODEL_VERSION` | azureopenai | the exact model version to deploy (e.g. `2024-11-20`) |
| `AZURE_OPENAI_SKU` | azureopenai | the account SKU the run creates (e.g. `s0`) |
| `AZURE_OPENAI_DEPLOYMENT_SKU` | azureopenai | the deployment SKU tier the run requests for its chat deployment (e.g. `Standard`; the tier choice and its trade-off are in [azureopenai-notes.md](project/azureopenai-notes.md)) |
| `CREDPROX_M52_BILLABLE` | azureopenai | set to `1` to arm the whole billable run: create the resource, spend one tiny chat through it, destroy it again; absent or any other value creates nothing and skips the chat |
| `CREDPROX_M52_AOAI_ROLE_WAIT_SECONDS` | azureopenai | OPTIONAL: how long the armed run waits for its role assignment to go live on the created endpoint (default 300); must be a positive whole number of seconds or the run refuses |
| `CREDPROX_M52_AOAI_PURGE_WAIT_SECONDS` | azureopenai | OPTIONAL: how long destroy polls the soft-deleted list for the run's account name to go absent (default 300); must be a positive whole number of seconds or destroy refuses before issuing any write |
| `GOOGLE_SA_EMAIL` | google | the service-account email whose RS256 assertion the run mints |
| `GOOGLE_SA_PRIVATE_KEY_BASE64` | google | base64 of the JSON key file's `private_key` PEM |
| `GOOGLE_PROJECT_ID` | google | the GCP project id the service account belongs to (not a secret) |
| `OPENAI_API_KEY` | openai | an OpenAI API key (starts with `sk-`), the bearer value |
| `CREDPROX_M56_BILLABLE` | openai | `1` arms the billable chat+stream cell (2 calls); else skips |
| `OPENAI_CHAT_MODEL` | openai | OPTIONAL model id; overrides run-time choice (not a secret) |

The file may hold variables for only some runs. A run with missing variables SKIPs
and lists the names it needs. Each run passes only its own variables to its test
process, with these additions:

- `agenttokens` also passes `ANTHROPIC_API_KEY` and `CREDPROX_M53_BILLABLE` when set.
- `foundrylocal` passes `CREDPROX_M54_BILLABLE` and `ANTHROPIC_API_KEY` together, and
  only when `CREDPROX_M54_BILLABLE=1`.
- `azureopenai`, when armed, passes `CREDPROX_M52_BILLABLE` and the endpoint and
  deployment the run created. An `AZURE_OPENAI_ENDPOINT` or `AZURE_OPENAI_DEPLOYMENT`
  in the file is ignored.
- `openai` passes `CREDPROX_M56_BILLABLE` only when it is `1`, and `OPENAI_CHAT_MODEL`
  when set.

A stray value therefore never arms a billable call. The leak scan covers every secret
variable in the file, whichever run it belongs to. Older per-vendor files are not
read; if one is still present, the runner says once that it is ignored.

The one command that fills the file (hidden prompts; Enter keeps a value as it is):

```bash
./scripts/live-credentials.sh           # fills or updates live.env, mode 600
./scripts/live-credentials.sh status    # names, set/unset, mode — never values
```

The GitHub App private key is taken as a PEM file path and stored base64 on one
line. API keys are read with `read -rsp`, so they appear on no command line and stay
out of your shell history. `TENANT_ID` can be read from your `az` sign-in instead of
typed. The graph run's client id and secret, the agenttokens run's apps and secrets,
and the aca run's vault material are not in this file: each run creates them and
deletes them again.

You can also build the file by hand. The `umask` makes it owner-only from the start,
`read -rsp` hides the key, and the final `chmod` sets the mode explicitly:

```bash
umask 077
mkdir -p ~/.config/credprox-live
read -rsp 'Anthropic API key: ' key; echo
{
  printf 'APP_ID=%s\n' '<your-app-id>'
  printf 'INSTALLATION_ID=%s\n' '<your-installation-id>'
  printf 'PRIVATE_KEY_BASE64=%s\n' "$(base64 -w0 /path/to/private-key.pem)"
  printf 'ANTHROPIC_API_KEY=%s\n' "$key"
  printf 'TENANT_ID=%s\n' "$(az account show --query homeTenantId -o tsv)"
} > ~/.config/credprox-live/live.env
unset key
chmod 600 ~/.config/credprox-live/live.env
```

Leave out the lines for runs you do not use. The Entra and Azure runs (graph,
agenttokens, foundrylocal, aca, azureopenai) also need the `az` CLI on `PATH` and signed
in (`az login`); the secretless credential style uses that sign-in. The aca run also
needs the `az containerapp` extension, and Docker for the image push. These are checked
before anything is created.

## Outcomes

| Outcome | When | Exit |
|---|---|---|
| PASS | every check for that vendor below held against the real vendor | 0 |
| FAIL | a check failed, or secret material appeared in the run log (the kind is named, the content never is) | 1 |
| SKIP / refused | a prerequisite is missing; nothing has been created (see below) | 2 |

A run SKIPs when:

- the file or a variable is missing (each missing name is listed);
- the file's mode is not exactly 600 (the actual mode is named);
- for the Entra and Azure runs, `az` is missing or not signed in;
- for an armed `azureopenai` run, `curl` is missing (the unarmed run needs neither `az`
  nor `curl`);
- for `foundrylocal`, no local model server answers, or the selected model fails one
  tiny chat (the model id and HTTP status are named).

Values are read exactly as written, with no quote stripping. A value with the wrong shape (a quoted
key, a key that is not base64) is not a SKIP: the live cell checks it and FAILs, naming which
variable is wrong, never its content.
Two waits can also FAIL a run before its live test starts. In both cases the destroy
step still runs, so nothing is left behind:

- A run-created client secret must mint a token within
  `CREDPROX_M46_SECRET_WAIT_SECONDS` (default 120, polled every 5 seconds).
- Entra adds a new app-role assignment to issued tokens only after a delay. An
  agenttokens run waits until the mapped token carries both app roles (`docs-read` and
  `model-call`), for up to `CREDPROX_M46_ROLE_WAIT_SECONDS` (default 300; a run can
  overshoot by about 20 seconds).

## What a GitHubApp PASS proves

- CredProx minted the app JWT and made **exactly one** exchange for an installation
  token at GitHub (counted inside the host by its own `CredProx` meter, observed by
  the startup-hook witness — no test double sits on this path).
- Two real API calls (`GET /github/installation/repositories`) were forwarded and
  GitHub answered **200** to both, as the installation (`Server: github*` asserted).
- The second call was served from the cached token — no second exchange.
- The captured host log and test output contain none of the loaded secret material
  and no token/JWT shapes (a scanner runs over both, in-test and in the runner).

Everything the live test does against GitHub is read-only.

## What an AiGateway PASS proves

- The shipped AiGateway sample, pointed at `https://api.anthropic.com/` by
  configuration only (the README's Anthropic-style recipe: the key sent as
  `x-api-key` with no prefix, `anthropic-version` via a route transform), answered
  a caller-authenticated `GET /ai/v1/models` with a real **200** — the caller held
  only its own caller key, never the provider key.
- An unknown caller key was refused with **401** and an operation outside the
  caller's allow-list with **403**, both as CredProx's own problem document — and
  the 403 carried no Anthropic `request-id` header, so the request never left the
  machine.
- **A PASS run makes zero billable calls.** The only upstream call is the models
  list (`GET /v1/models`, no tokens); the messages POST is refused at the proxy.
- The captured host log and every caller-visible body contain none of the loaded
  key material and no `sk-ant-` shape (the scanner runs in-test and in the runner).

## What a MicrosoftGraph PASS proves

- The shipped MicrosoftGraph sample, with ONLY the overrides its README names
  (`TokenEndpoint`, `ClientId` and the secret via the CredProx secrets key for the
  OAuth style; `ASPNETCORE_ENVIRONMENT` alone for the secretless style), reached
  real Microsoft Graph with **both** credential styles: the client-credentials
  style via `GET /graph/v1.0/users?$top=1` (an application token carries no
  signed-in user for `/me`), answered **403** with a Graph `request-id` header.
  The caller sees it the way CredProx shows every vendor error: a
  `credprox.vendor_error` problem document with the status kept and Graph's own
  error embedded in `extensions.vendor_detail`, whose code is
  `Authorization_RequestDenied`. That is Graph's own refusal, which means the tenant
  issued a real app-only token and CredProx attached it: Graph accepted it as a
  token and refused it for holding no permission. The same check proves vendor
  error normalisation against a real vendor. And the Azure CLI identity
  style via `GET /graph/v1.0/me`, answered **200**.
  What is NOT proven here is an app-token 200: that would need admin consent,
  which this run deliberately does not take.
- The client id and secret the first style used belonged to an app registration
  this run created and deleted again before the runner exits; the app held **no**
  application permission and no admin consent — that absence is the proof the run
  needs. One 30-day client secret was piped straight to the scratch handoff, never
  printed; the destroy read-back — zero app registrations, zero service principals,
  scratch dir removed — is what lets the run PASS, and any leftover fails it.
- The destination stays exactly as shipped (`graph.microsoft.com`); the captured
  run log and caller-visible bodies contain neither the run-created client secret
  nor any `eyJ` JWT shape (the scanner runs in-test and in the runner).
- Cost per run: nothing billable. Entra app registrations and their password
  credentials carry no charge, and the run creates nothing in any resource group.

## What an AgentTokens PASS proves

- The shipped AgentTokens sample, with only the overrides its README names
  (`Authority` for the run's tenant, `Audience` — the API's own client id, the
  form Entra's v2 access tokens carry — and the mapped client's id in the
  caller's `TokenClientIds`), accepted a **real Entra-issued app token** for the
  run-registered API with **200** and forwarded the request stripped: CredProx
  removes the caller's `Authorization` header after authenticating, and the
  stand-in upstream confirmed the caller's `Bearer` token never arrived.
- A second real token — same tenant, the same `docs-read` and `model-call` app
  roles, but minted by a client that is NOT a configured caller — was refused with **401** as CredProx's
  own `credprox.caller_unauthenticated` problem document, and the stand-in's
  request counter did not move: the refusal is CredProx's decision before any
  upstream was touched, not a vendor artifact.
- One change from the shipped sample: the destination is the `docs.example.com`
  placeholder, so the run repoints it (and only it) at a loopback stand-in. The
  destination is not the thing under proof; the token validation and caller
  mapping are. The stand-in never echoes the `Authorization` value it receives.
- The three app registrations (resource app with its exposed identifier
  `api://<its own app id>` and its `docs-read` and `model-call` application roles,
  mapped and unmapped client apps, both roles assigned to both) and both 30-day
  client secrets
  belonged to this run; the secrets and that identifier were piped straight to
  the mode-600 scratch handoff and never printed. The identifier takes the
  app-id form because a tenant's default protection policy refuses a fixed
  `api://` name at create; the live cell reads the audience from the handoff.
  The destroy
  read-back — zero app registrations, zero service principals and zero app-role
  values under all three display names, scratch removed — is what lets the run
  PASS, and any leftover fails it.
- The captured run log and caller-visible bodies contain neither minted client
  secret nor any `eyJ` JWT shape (the scanner runs in-test and in the runner).
- Cost per run: nothing billable by default. Entra app registrations and their
  password credentials carry no charge, and the run creates nothing in any resource
  group.
- Billable opt-in: with `CREDPROX_M53_BILLABLE=1` and an Anthropic key loaded (the
  Secrets table above), one cell runs the shipped agent for real against the vendor
  — cheapest model, small token budget, fixed short prompt, a few cents. Without
  the opt-in that cell skips with a stated reason; it never fails for being absent.

## What an AzureContainerApps PASS proves

- The shipped AzureContainerApps sample ran **as shipped** — two containers in one
  app (the CredProx proxy and the shipped stand-in vendor), internal ingress only —
  on a Consumption container apps environment, pulling both images from the run's
  own registry with the kubelet identity.
- The proxy read its vendor credential from Key Vault through its user-assigned
  managed identity: the app spec carries secret references only; the value never
  appears in the spec, the log, or argv.
- C1: `GET /health` answered **200** unauthenticated. C2: a call carrying a valid
  caller key reached the stand-in vendor and answered **200**, and the body showed
  the vendor `Authorization` as `Bearer [redacted]` — the caller key did not reach
  the vendor, and the vendor key never reached the caller. C3: the same call with no
  caller key was refused **401** by the proxy. All three ran inside the cluster as an
  acacheck job; the job reaching `Succeeded` with 3/3 is the gate, and a start that
  returns no name is resolved from the job's execution list, never by re-starting.
- The deploy read-backs decide before verify runs: app identity type
  `UserAssigned`, image-pull identity on, two identities attached, and the running
  container stamped with the digest the push step read back — any mismatch refuses
  the run.
- Everything is deleted before the runner exits, on the failure path too, and the
  deletion is read back: resource group polled to gone, Key Vault **PURGED** (purge
  protection is omitted, not disabled), registry and both identities gone, role
  assignments zero, scratch removed — any survivor fails the run.
- Limits. The live leg is driven by the script and internal-only: no test process
  reaches the app from outside; the offline proofs are canned-az read-back cells and
  a loopback cell that runs the same three checks against the shipped host and
  stand-in on localhost. The two containers share a pod, so the proxy reaches the
  stand-in at localhost (stated in the app template header). And deploy passes
  `--urls` as a container arg because the shipped `appsettings` `Urls` setting beats
  the `ASPNETCORE_URLS` value set in the image.
- Cost per run: the SKUs are the smallest available — a standard Key Vault, a Basic
  registry, Consumption execution for app and job — and the resource set lives for
  minutes; after destroy nothing bills. A what-if plan of the resource set
  (`infra/azure/credprox-m46-aca-sub.bicep`) is available before apply. Like every
  other live step, running it acts on your Azure subscription.

## Offline checks, without secrets

The offline legs of `tests/CredProx.LiveTests` always run (Layer=Offline): the
witness counts exactly one exchange and one cache hit against the local stand-in,
the AiGateway cell shows the provider key reaching its stand-in while the caller
sees only `Bearer [redacted]` and both refusals leaving the stand-in's call count
untouched, the leak scanner bites on planted fake secret material (including a
lone `gho_` and a lone `sk-ant-` value), and the env-file contract (missing names,
mode refusal, 600 round-trip, value-shape problems) is tested for every run.
The Entra vendors' lifecycle scripts are tested too, against a canned `az` stub on
PATH: the destroy read-back flips its own exit code when the canned lists still
show leftovers (app registrations and service principals for both vendors, plus
leftover app-role values for agenttokens), create
pipes the run-created secrets to the mode-600 scratch handoff without echoing them
anywhere, the create-side read-backs fail loudly when the canned API output shows
no `api://` identifier, an app-role set that is not exactly `docs-read` plus
`model-call` (the canned values arrive in reversed order, so a positional compare
cannot pass by luck), or no role assignment on a client SP, the agenttokens cells
also prove the three apps stay three distinct principals end to end, the signed-in and no-az
gates die before any write verb, and `--dry-run` prints the plan without calling
a write verb. The aca script carries the same proof depth: its sign-in and extension
gates die before any write verb, vault secrets are passed only as `--file` arguments
with the minted values asserted absent from stdout, stderr and the log, every pushed
digest is read back from the registry rather than trusted, the deploy
identity/pull/stamp read-backs are asserted to flip the exit code, a verify start
that returns no name consults the execution list exactly once, and destroy's
read-backs — purge state, zero role assignments, resource group gone — each have
their own leftover cell. The acacheck trio is also tested offline by a
loopback cell that execs the shipped host, the shipped stand-in and the harness's
acacheck mode on localhost.
The live cells skip loudly when an env file is absent and the runner turns that
into exit 2.

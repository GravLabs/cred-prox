# PowerBI: a Power Query report with its own caller key

The analyst's report should refresh itself from the vendor's records feed without
anyone pasting a vendor password into a data source dialog. This example puts
CredProx between Power Query and a paged records API: the report authenticates
with its own caller key (as an `api-key` query parameter, which this caller
opts into with `QueryParameterName`; the `X-API-Key` header shape works too),
and CredProx performs the vendor's session login, reuses it across every page
call, and strips the caller key before anything leaves the gateway.

The vendor here is a WireMock stand-in with three paged pages and a form login,
so everything runs offline.

## What it shows

- Caller authentication by API key — the report's key is issued to the report,
  revocable on its own, and never equals the vendor's credentials.
- The `LoginExchange` credential doing a sign-in once and reusing the session
  across a paged walk (`/records`, `?cursor=p2`, `?cursor=p3`).
- The report's operation allow-list — the key is good for `GET /records`
  only; a route outside it is refused `403` before the vendor is reached.
- Both key shapes the Power Query Web connector can send, measured against
  this caller rather than assumed: the header shape, and the `ApiKeyName`
  query-string shape the caller opts into with `QueryParameterName` and which
  is stripped before forwarding (the Learn quote below).

## When to use it

A Power BI or Power Query report reads a vendor API that needs a login, and you do not want
the vendor password stored in the report or its gateway. The report holds only its own
caller key, which you can rotate or revoke in CredProx.

## The files

| File | Role |
| --- | --- |
| `Program.cs`, `appsettings.json` | the gateway: caller keys on, one records route, login-exchange credential |
| `PowerBIReports.pq` | the M query — paste into Power BI Desktop's Advanced Editor |
| `docker-compose.yml`, `wiremock/mappings/` | the stand-in vendor: form login pinned to the configured user, three cursor-paged pages, and an `/archive` route outside the allow-list |
| `smoke.sh` | offline check entry point |

## Run it

```bash
docker compose -f samples/PowerBI/docker-compose.yml up -d     # vendor on :8112
dotnet run --project samples/PowerBI                           # gateway on :5113
```

The pages, through the gateway, with the demo caller key:

```bash
curl -s http://localhost:5113/records -H 'X-API-Key: powerbi-report-key-2026'
curl -s 'http://localhost:5113/records?cursor=p2' -H 'X-API-Key: powerbi-report-key-2026'
# this caller also accepts its key as the api-key query parameter
curl -s 'http://localhost:5113/records?api-key=powerbi-report-key-2026'
# /archive exists on the stand-in but is outside this key's allow-list: 403
curl -s http://localhost:5113/archive -H 'X-API-Key: powerbi-report-key-2026'
```

Without a key you get a `401` problem (`credprox.caller_unauthenticated`) and
the vendor is never called. The key `powerbi-report-key-2026` is a public demo
value; the repository commits only its SHA-256 hash. Put real key hashes in
your secret store, as always.

In Power BI Desktop: Get Data → Blank Query → Advanced Editor, paste
`PowerBIReports.pq`, run. Six rows across three pages. When asked for a
credential for `http://localhost:5113` choose **Anonymous** — the key is in the
query itself (see the key shapes below).

## Refreshing in the Power BI service

Publishing the report moves the same query to the service; scheduled refresh
re-runs it on the service's schedule. The service must be able to reach the
gateway at `http://localhost:5113`-equivalent address on your network:

- **On-premises data gateway** or **Virtual Network gateway** — install one on a
  machine that can reach CredProx, then map this data source (the `Web` source
  type, this URL) through it in the report's settings.
- **Direct cloud refresh, no gateway** — when CredProx is publicly reachable
  (for example a Container Apps deployment, as in
  [AzureContainerApps](../AzureContainerApps/README.md)), the service can
  refresh it directly over the public endpoint.

Security note for that last shape: a public CredProx endpoint must keep the
caller-key gate switched on — the demo caller here authenticates with a key, and
a published report refreshes unattended, so the key is the only thing standing
between the service and your vendor feed. Serve it over HTTPS only (the key
rides the request — as a query parameter in this sample), keep a distinct key
hash per report rather than sharing one
caller across reports, and keep the vendor credential itself in configuration
or Key Vault — the report can never see it either way.

## The caller key shape — both shapes, from the source

`Web.Contents` has two ways to carry a key, and this sample's caller accepts
both:

- **`Headers`**: the key travels as a request header, which is what CredProx
  reads by default. The default header name is `X-CredProx-Key`
  (`CredProx:CallerAuth:HeaderName`); this sample sets it to `X-API-Key` on
  purpose — `Web.Contents` lets the query name any header, and `X-API-Key` is
  the conventional spelling for vendor APIs, so the name shown is
  configuration, not a constant. The cost: the key value is written in the
  query text, so it lives inside the `.pbix` / query definition. Treat that
  file as holding a credential.
- **`ApiKeyName`** (what `PowerBIReports.pq` uses): the Microsoft Learn
  reference for `Web.Contents` says:
  "ApiKeyName: If the target site has a notion of an API key, this parameter
  can be used to specify the name (not the value) of the key parameter that
  must be used in the URL. The actual key value is provided in the credential."
  <https://learn.microsoft.com/en-us/power-query/web-contents>
  That is a **query-string** presentation. This caller opts into exactly that
  shape: `CredProx:Callers:powerbi-report:QueryParameterName` is set to
  `api-key`, so the gateway reads the key from the parameter and then strips
  it before forwarding — the vendor journal shows no `api-key` on any URL
  (measured: `QueryShapeKey_IsAccepted_StrippedOnForward`). On a caller
  without `QueryParameterName` the query shape is keyless and gets `401`;
  where both shapes arrive, the header wins; a request that repeats the
  parameter is refused rather than guessed at. The weaker property: the key
  rides the URL, and ASP.NET Core's request log records the full request URL
  at `Information` — so the key can land in the host's own log lines even
  though CredProx never logs it.

## Signing in with an organisational account

The Web connector also lists **Organizational Account** sign-in
([connector summary](https://learn.microsoft.com/en-us/power-query/connectors/web/web)).
Whether it can bootstrap from a gateway's `401` response carrying
`WWW-Authenticate: Bearer authorization_uri="..."` (the Entra discovery
challenge) is **not confirmed by Microsoft's published docs** — a search of
Learn for that behaviour surfaced no article stating it. Until that is
confirmed: don't rely on it, and note that CredProx emits no bearer challenge
today, so the discovery has nothing to discover. Whether to emit one is an
open design question for the project.

## The report's operation allow-list

The `powerbi-report` caller lists exactly one operation: `GET /records/**`
(`Operations` inside its `Callers` entry). On the key path an empty list
allows every route the caller can reach, so the sample names the one route
the report needs. The stand-in also serves `/archive` on the same cluster:
with the good key it gets `403` with `credprox.operation_not_allowed` and
the vendor journal stays empty
(`RouteOutsideAllowList_IsRefused_NoVendorCall`).

## What the vendor sees

The stand-in vendor keeps a request journal (`http://localhost:8112/__admin/requests`).
After one page walk through the gateway it holds exactly one `POST /vendor/login`
and three `GET /records` calls — each carrying the session id in `Authorization`,
and none carrying the caller key. The report's key never reaches the vendor, and
the vendor's password never reaches the report. The login stub answers only a
form that carries the configured user (`pipeline-reader`) — a credential edited
to any other value cannot sign in — and one test asserts the recorded sign-in
body carries exactly that user.

## Verify it

Run `samples/PowerBI/smoke.sh`. The tests (offline, in
`tests/CredProx.SampleSmokes`):

| Cell | What it pins down |
| --- | --- |
| `HeaderKey_PagesThrough_AllPagesArrive` | three pages arrive, one sign-in at the vendor carrying the configured user, every page call carries the session, no caller key |
| `QueryShapeKey_IsAccepted_StrippedOnForward` | the `ApiKeyName` (query-string) shape authenticates and pages arrive, with one sign-in — and no recorded vendor URL carries the key |
| `MissingOrWrongKey_IsRefused_NoVendorCall` | no key and a wrong key both get `401`, neither touches the vendor |
| `RouteOutsideAllowList_IsRefused_NoVendorCall` | the good key on `/archive` (outside the allow-list) gets `403` and the journal stays empty |
| `CallerSeesNoVendorSecret` | neither the vendor session nor its password ever appears in what the report receives |

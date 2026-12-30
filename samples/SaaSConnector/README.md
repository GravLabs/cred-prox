# SaaSConnector: one backend, many customers

## What it shows

Your product integrates with **each customer's own vendor tenant**: their Salesforce,
their ServiceNow, their Workday — each with its own instance URL and its own OAuth
client. The backend should only ever have to say **which customer it is acting for**.
CredProx holds every customer's credential, resolves that customer's instance, and
keeps customers strictly apart.

This is the shape a multi-tenant integration takes: **one caller** (the SaaS backend,
authenticated by its caller key) acting for **many customers**, the customer named
**per request** by an `X-Customer` header. Where
[PerCallerCredentials](../PerCallerCredentials/README.md) partitions one credential per
*caller*, this sample uses the same partition mechanism one level down: the header
value is the partition, and the **same partition drives both the destination template
and the credential template**. The backend code knows nothing about tenants:

```text
backend: POST /api/data                  CredProx                    vendor tenants
────────────────────────────────────►  ┌──────────────────────────┐  ┌────────────────────────┐
  X-CredProx-Key: <backend key>        │ caller key check         │  │ /acme/api/data         │
  X-Customer: acme                     │ admission: X-Customer in │─►│ Authorization:         │
                                       │   both allow-lists?      │  │   Bearer tok-acme-1    │
                                       │ expand {partition} into  │  ├────────────────────────┤
                                       │   instance + client      │  │ /globex/api/data       │
                                       │ fetch/cache token        │─►│ Authorization:         │
                                       │   per (cred, partition)  │  │   Bearer tok-globex-1  │
                                       └──────────────────────────┘  └────────────────────────┘
```

`VendorStub/` is the stand-in vendor: one tenant per customer, each with its own
OAuth client and data, minting tokens shaped `tok-<tenant>-<n>` and accepting only
its own prefix — so a token minted for one customer cannot read another's data even
when offered. It journals every request it receives (method, path, `Authorization`,
and the `X-Customer` header it got — the journal is also the witness that the stripped
tenant header never arrives); the smoke cells read that journal as the isolation
witness, and it holds only demo values by construction.

## When to use it

- You build a product that integrates with **each customer's own vendor tenant**, and
  your backend should only ever name the customer — not the instance URL, not the
  OAuth client, not the secret.
- You want customer onboarding and offboarding to be **config reloads on the running
  host**, not restarts: add a customer to the allow-lists and give it its secret; its
  very next call works.
- You want fail-closed admission: a customer value outside the allow-lists is refused
  `400 credprox.partition_not_allowed` before any vendor call, and the value is never
  echoed back.

## Run it

From a clone of the repo (the sample consumes the packed packages):

```bash
for p in src/*/; do dotnet pack "$p" -c Release -o artifacts/packages; done
dotnet build samples/SaaSConnector -c Release
dotnet build samples/SaaSConnector/VendorStub -c Release
```

Terminal 1 — the vendor (three pre-registered tenants: `acme`, `globex`, `initech`;
`initech` starts **outside** the allow-lists — it is the customer you onboard below):

```bash
dotnet run --project samples/SaaSConnector/VendorStub -c Release \
  --no-build --urls http://127.0.0.1:5391
```

Terminal 2 — the proxy (`ASPNETCORE_ENVIRONMENT=Development` repoints the config's
compose hostnames at the loopback ports):

```bash
ASPNETCORE_ENVIRONMENT=Development dotnet run --project samples/SaaSConnector \
  -c Release --no-build --urls http://127.0.0.1:5390
```

In containers (needs the pack above; the images build from the repo root):

```bash
docker compose -f samples/SaaSConnector/docker-compose.yml up --build
```

## Expected output

The request without a vendor credential, and what the vendor actually receives:

```bash
curl -s http://127.0.0.1:5390/api/data \
     -H 'X-CredProx-Key: saas-backend-demo-key' -H 'X-Customer: acme'
# {"tenant":"acme"}
curl -s http://127.0.0.1:5391/journal
# ["POST /acme/oauth/token |  | X-Customer:", "GET /acme/api/data | Bearer tok-acme-1 | X-Customer:", ...]
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:5390/api/data \
     -H 'X-CredProx-Key: saas-backend-demo-key' -H 'X-Customer: initech'
# 400   credprox.partition_not_allowed — refused before the vendor was touched
```

The journal shows the tenant header stripped (`X-Customer:` empty) and only the
customer's own token on the customer's own instance.

## Configuration

```jsonc
"CredProx": {
  "Callers": {
    "saas-backend": {
      "Keys": [ { "KeyId": "k1",
                  "KeyHash": "sha256:a8824bc697f2…5dab" } ]   // the demo key's hash
    }
  },
  "Destinations": {
    "vendor": {
      "Template": "http://vendor:8080/{partition}",           // the customer's instance
      "Partition": "header:X-Customer",
      "Allowed": [ "acme", "globex" ],
      "StripHeader": true                                      // the tenant header stops here
    }
  },
  "Credentials": {
    "vendor": {
      "Type": "OAuthClientCredentials",
      "TokenEndpoint": "http://vendor:8080/{partition}/oauth/token",
      "ClientId": "saas-{partition}",
      "ClientSecret": "secret:vendor-{partition}-secret",
      "Partition": { "From": "header:X-Customer", "Allowed": [ "acme", "globex" ] }
    }
  },
  "Secrets": {
    "vendor-acme-secret": "change-me-acme",
    "vendor-globex-secret": "change-me-globex"
  }
}
```

One destination entry and one credential entry serve every customer: `{partition}`
expands into the admitted `X-Customer` value everywhere it appears — the instance
URL, the token endpoint, the client id, the secret reference. The `Allowed` lists
are **fail-closed admission**: a value outside them is refused with
`400 credprox.partition_not_allowed` **before any vendor call**, and the refused
value is never echoed back. Both sides (destination and credential) accept
`header:<Name>` as a partition source and are matched exactly — no trimming, no case
folding, no decoding (leading and trailing spaces are not part of an HTTP header
value, so `acme ` arrives as `acme`) — so a crafted `X-Customer` like `../globex` cannot decode or
path-trick its way into another tenant.

The backend authenticates to CredProx with a **caller API key**, not a caller
token: it is a single long-running service whose secret already lives in its
configuration, so a key (held as a SHA-256 hash here, never the plaintext) is the
smallest honest shape; a per-deployment workload identity would be the choice when
many distinct services share the gateway.

## The customer lifecycle, without a restart

Live reload covers `Callers`, `Credentials`, `Destinations` and `KillSwitch`, so
customer lifecycle is **an edit to the running host's `appsettings.json`**:

- **Onboard**: add the customer to both `Allowed` lists and give it its vendor
  secret. Its very next call works.
- **Offboard by removal**: remove it from the lists. Its next call is refused
  `400 credprox.partition_not_allowed`; everyone else keeps serving.
- **Offboard by kill switch**: `"KillSwitch": { "Callers": [ "saas-backend" ] }`
  refuses every customer of that backend with `503 credprox.caller_disabled` —
  no vendor call at all — and removing it serves again.

## Production notes

- The per-customer cache is keyed per (credential, partition) by a typed **record**
  (`TokenCacheKey(string Credential, string? Partition)` in `InMemoryTokenCache`) — the
  partition is a field, never a segment of a joined string, so partition values cannot
  re-segment each other into one key.
- Partition matching is exact: no trimming, no case folding, no decoding — a crafted
  value cannot path-trick or decode its way into another tenant.
- The tenant header is stripped at the destination (`StripHeader`), so the vendor never
  sees it; the vendor's own journal is the isolation witness.
- Customer lifecycle is config reload — onboard, offboard by removal, or offboard the
  whole backend with the kill switch — with no restart.

## What this guarantees

Each guarantee is a named cell in `tests/CredProx.SampleSmokes` (run with
`./smoke.sh`); the vendor's own journal is the witness, not the proxy's word.

| Guarantee | Cell |
|---|---|
| Each customer reaches its own instance and carries only its own token | `TwoCustomers_EachReachesOwnInstance` |
| An unlisted customer is refused 400 before any vendor call; the value is never echoed | `UnknownCustomer_400_NoVendorCall` |
| A crafted customer value or path cannot move a request to another tenant's base | `CraftedPath_CannotCross` |
| Tokens are cached per customer — two calls per customer cost one token exchange each, and a cache key never serves one customer the other's token | `TokenCache_PerCustomerNoCollision` |
| Adding a customer to the config file works on the running host, no restart | `Onboard_ByConfigReload` |
| The caller kill switch refuses every customer of the backend, vendor untouched, and lifts cleanly | `Offboard_KillSwitch` |
| Removing a customer offboards it immediately while other customers keep serving | `Offboard_ByCustomerRemoval` |

`TokenCache_PerCustomerNoCollision` pins that each customer's rounds cost one exchange
and always carry its own token.
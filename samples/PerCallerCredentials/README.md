# PerCallerCredentials: one route, one credential, one vendor account per caller

## What it shows

Three inbound callers share **one route and one credential definition**, yet each is served
by a **different Keycloak account**: the credential is partitioned `caller:`, and its
`ClientId`/`ClientSecret` templates expand `{partition}` to the authenticated caller name.
A fourth thing happens for free: `app-readonly` carries an operation allow-list, so its GETs
pass and its POST is blocked with 403 before anything is forwarded. Every call — proxied or
rejected — lands in the audit sink with the caller identity, the credential NAME (never a
value), status, latency and bytes.

## When to use it

- Several callers share one route, but each must reach the vendor with **its own account**
  — one credential definition, partitioned by caller, no per-caller config duplication.
- You want an operation allow-list per caller (this one's read-only caller gets GETs and
  a 403 on POST) enforced before anything is forwarded.
- You want every call — proxied or rejected — in the audit trail with the caller identity
  and the credential name, never a secret value.

## Run it

You need Docker (`docker compose up`), **from a clone of the repo** — the `--build` step
builds the sample's proxy and stand-in images from the repo tree
(`context: ../..`), so it fails at a `COPY` outside a clone. No accounts —
Keycloak runs locally with an imported realm.

The caller keys and client secrets here are throwaway demo values inside containers that
exist only for this example.

```bash
cd samples/PerCallerCredentials
docker compose up -d --build   # Keycloak (:5093), protected API (:5084), proxy (:5100)
```

The demo caller keys (high-entropy random values; see the note below):

```bash
KEY_A=9f3a7c2e5b8d1460ae7c4f2b9d8e1a63
KEY_B=2c5e8b1f7a3d9604c8b2e5f7a1d39c68
KEY_RO=7b1d4e8a2c6f9035d7e1b8a4c2f60d93
```

Caller app-a through the proxy:

```bash
curl -s -H "X-CredProx-Key: $KEY_A" http://localhost:5100/
```

Caller app-b, same route, same credential config:

```bash
curl -s -H "X-CredProx-Key: $KEY_B" http://localhost:5100/
```

The read-only caller: GET allowed, POST blocked by its allow-list:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -H "X-CredProx-Key: $KEY_RO" http://localhost:5100/
curl -s -o /dev/null -w '%{http_code}\n' -X POST -H "X-CredProx-Key: $KEY_RO" http://localhost:5100/
```

And with no key at all:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:5100/
```

## Expected output

```
credprox-app-a
```

```
credprox-app-b
```

The protected API echoes the `azp` claim — the Keycloak client the token was minted for.
Two callers, two vendor accounts, zero code. The read-only caller answers `200` then
`403`, and the keyless request answers `401`.

Watch the audit records:

```bash
docker compose logs proxy | grep credprox.audit
```

```
credprox.audit credprox.proxied_call: caller=app-a keyId=app-a-key-1 route=api vendor=api method=GET pathTemplate=/{**catch-all} status=200 latencyMs=41.2 bytes=15 credential=keycloak traceId=…
credprox.audit credprox.proxied_call: caller=app-b …
credprox.audit credprox.proxied_call: caller=app-readonly method=GET status=200 …
credprox.audit credprox.rejected_call: caller=app-readonly … method=POST status=403 …
```

Records carry the credential NAME (`keycloak`), never a secret value; the caller key value
never appears in any field even if its header is captured.

## Configuration

```jsonc
"CredProx": {
  "Callers": {
    "app-a":      { "Keys": [ { "KeyId": "app-a-key-1", "KeyHash": "sha256:dcb3aef7725465b634cf2e9f90b64dcbc99acfa09ee548071ce239b19c8f5ede" } ] },
    "app-b":      { "Keys": [ { "KeyId": "app-b-key-1", "KeyHash": "sha256:79581a6faf7c817949d5b28e6d65b86612099721b550c8cabbc39d84b35fcbf6" } ] },
    "app-readonly": {
      "Keys": [ { "KeyId": "readonly-key-1", "KeyHash": "sha256:be4539ba5f8f934219ac7e475deb280684808eef963a20dcfa918d7104b30aac" } ],
      "Operations": [ { "Route": "api", "Methods": [ "GET" ] } ]
    }
  },
  "Credentials": {
    "keycloak": {
      "Type": "OAuthClientCredentials",
      "TokenEndpoint": "http://keycloak:8080/realms/credprox/protocol/openid-connect/token",
      "ClientId": "credprox-{partition}",
      "ClientSecret": "secret:keycloak-{partition}-secret",
      "TokenTypeName": "Bearer",
      "Partition": { "From": "caller:", "Allowed": [ "app-a", "app-b", "app-readonly" ] }
    }
  },
  "Secrets": {
    "keycloak-app-a-secret": "credprox-app-a-secret",
    "keycloak-app-b-secret": "credprox-app-b-secret",
    "keycloak-app-readonly-secret": "credprox-app-readonly-secret"
  },
  "Audit": { "Enabled": true }
}
```

The route carries `CredProx.Credential=keycloak`. `{partition}` is the whole trick: the
token cache keys per partition too, so app-a and app-b never see each other's tokens.

## Production notes

- Caller keys must be **high-entropy random values** (128+ bits) — they are bearer secrets.
  The registry stores them as **unsalted SHA-256 hashes**: that is a lookup index, not a
  password store. A leaked config is only safe against offline cracking as long as the keys
  themselves are unguessable; rotate by adding a second key entry and retiring the old one.
- The token cache is keyed per (credential, partition), so one caller's token never serves
  another.
- Audit records carry the credential name and never a secret value; the caller key value
  never appears in any field even if its header is captured.

## What just happened

Tracing `curl -H "X-CredProx-Key: $KEY_A" http://localhost:5100/`:

1. Caller auth hashes the key and resolves it to `app-a` (constant-time over the hash).
2. The route's allow-list check passes (app-a has no restrictions; app-readonly's POST
   would stop here with 403).
3. The credential is partitioned `caller:` → partition value `app-a`; `ClientId` and
   `ClientSecret` templates expand `{partition}` to `credprox-app-a` / its secret.
4. CredProx fetches and caches a token **per partition** and forwards with it; the API
   validates the JWT and echoes `azp=credprox-app-a`.
5. The audit sink receives one record — caller, route, vendor, method, path template,
   status, latency, bytes, credential name, trace id — after the response completes.

## Verify it

One test per check, driving the real host over real sockets from
`tests/CredProx.SampleSmokes` against the sample's own Keycloak (the offline tests run
the proxy and its `StubApi/` vendor stand-in as host processes with
`ASPNETCORE_ENVIRONMENT=Development`):

```bash
dotnet test tests/CredProx.SampleSmokes --filter Sample=PerCallerCredentials
# or the one-line wrapper:
cd samples/PerCallerCredentials && ./smoke.sh
```

The tests: both callers hit their own Keycloak account; the read-only allow-list
(200 GET / 403 POST); keyless → silent 401; and the proxy's own audit sink writes a
proxied_call record for app-a and app-b and a rejected_call record for app-readonly.
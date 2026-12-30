# OAuthKeycloak: OAuth client credentials, end to end

## What it shows

The full OAuth loop with a **real Keycloak**: CredProx fetches client-credentials tokens,
caches them (one token serves a concurrent burst — single-flight), attaches them to
forwarded requests, and transparently refreshes when the upstream rejects a revoked token
(refresh-on-401). The API behind the proxy is `StubApi/`, a small vendor stand-in that
validates the tokens with ordinary ASP.NET JwtBearer — the sample itself is only the
CredProx host, and the proxy side is pure configuration.

## When to use it

When your vendor authenticates with OAuth 2.0 client credentials and you want CredProx to
hold the client secret, fetch and cache the token, and refresh it without the caller ever
seeing a 401. The same shape works against any conformant token endpoint; Keycloak here
is the local stand-in.

## Run it

Docker (`docker compose up`), **from a clone of the repo** — the `--build` step builds
the sample's proxy and stand-in images from the repo tree (`context: ../..`), so it fails
at a `COPY` outside a clone. No accounts — Keycloak runs locally with an imported realm.
The client secret here is a throwaway value inside a container that exists only for this
example.

```bash
cd samples/OAuthKeycloak
docker compose up -d --build      # Keycloak (:5103), protected API (:5082), proxy (:5099)
```

First request through the proxy — **no credential goes in**:

```bash
curl -s http://localhost:5099/secrets
```

```
Bearer [redacted]
```

That is the protected API echoing the `Authorization` header it received, with one
difference: the JWT CredProx obtained from Keycloak and attached is a secret, so response
scrubbing removes it from the caller's view before the body ever reaches them. The raw
token is the API's to know — `curl -s http://localhost:5082/seen` shows what it actually
received. Hitting the protected API directly with the same path returns 401 — the API is
genuinely protected; only CredProx holds the client secret. (Keycloak itself answers 404
for that path — the 401 is the API refusing an untokened request.)

## Expected output

- First request: `Bearer [redacted]` — the token arrived and was scrubbed from the
  caller's view.
- The API's own record (`/seen`, `/seen-count`) shows the real token and how many
  distinct tokens it has accepted.
- After `/revoke`, the next request still returns 200 — CredProx refreshed and retried
  before the caller ever saw the 401 — and `/seen-count` rises by one: a NEW token
  arrived.
- A 10-request concurrent burst all carry one token.

## Configuration

```jsonc
"CredProx": {
  "Destinations": { "api": { "Template": "http://api:8080" } },
  "Credentials": {
    "keycloak": {
      "Type": "OAuthClientCredentials",
      "TokenEndpoint": "http://keycloak:8080/realms/credprox/protocol/openid-connect/token",
      "ClientId": "credprox-api",
      "ClientSecret": "secret:keycloak-secret",
      "TokenTypeName": "Bearer"
    }
  },
  "Secrets": { "keycloak-secret": "credprox-api-secret" }
}
```

The route carries `CredProx.Credential=keycloak`. That is the entire vendor integration.

## Production notes

Put the client secret in your secret store (`CredProx__Secrets__keycloak-secret` or a
vault), not in `appsettings.json`. The `/revoke` endpoint in the stand-in is a deliberate
stand-in for vendor-side revocation (real vendors each have their own mechanism); what it
demonstrates is CredProx's reaction to any 401: invalidate the cached token, fetch a
fresh one, retry once.

## Watch the interesting parts

```bash
# Same token on every request (cache) — the API's record, since the caller's echo is redacted:
curl -s http://localhost:5099/secrets >/dev/null; curl -s http://localhost:5082/seen-count   # 1
# Refresh-on-401: tell the API to reject the token it last accepted, then request again.
curl -s -X POST http://localhost:5082/revoke
curl -s -o /dev/null -w '%{http_code}\n' http://localhost:5099/secrets   # 200 — CredProx refreshed
curl -s http://localhost:5082/seen-count                                 # 2 — a NEW token arrived
```

## Verify it

One test per behavior, driving the real proxy and API processes over real sockets from
`tests/CredProx.SampleSmokes`. Keycloak runs from `docker-compose.yml`; the processes run
with `ASPNETCORE_ENVIRONMENT=Development`, whose `appsettings.Development.json` replaces
the compose-network hostnames with the exposed ports — no code change:

```bash
dotnet test tests/CredProx.SampleSmokes --filter Sample=OAuthKeycloak
# or the one-line wrapper:
cd samples/OAuthKeycloak && ./smoke.sh
```

The tests check the protected path, refresh-on-401 (a NEW token reaches the API after
`/revoke`), and that a 10-request concurrent burst all carry one token — proven against
the API's own record of distinct accepted tokens (cache + single-flight), since the
caller's echo shows the token redacted.

## What just happened

Tracing `curl http://localhost:5099/secrets`:

1. The route names credential `keycloak`; no cached token exists yet, so CredProx POSTs a
   client-credentials grant to Keycloak with Basic client auth and caches the result under
   its expiry.
2. The forwarded request carries `Authorization: Bearer <jwt>` to the protected API.
3. The API validates the JWT against Keycloak's JWKS (standard JwtBearer) and answers.
4. The next request reuses the cached token; concurrent first-time requests collapse into a
   single token fetch.
5. When the API 401s a revoked token, CredProx refreshes and retries once before the caller
   ever sees a response.
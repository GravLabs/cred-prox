# Caller API keys: authenticating the callers of your proxy

## What it shows

The other side of the credential story: vendor credentials go **out**, and this sample
shows who is allowed **in**. Callers present an `X-API-Key`; CredProx validates it before
any upstream call happens, and strips it so the upstream never sees it.

- **Key enforcement as config** — every CredProx route requires the caller key unless a
  route opts out with `CredProx.Caller: "anonymous"` metadata.
- **Secret-backed validation** — the store holds SHA-256 hashes compared in constant
  time; the hash declaration is itself a `secret:` reference, so no key material sits in
  a route match or config literal.
- **Indistinguishable refusals** — a missing key and a wrong key both get the same 401,
  and nothing about the presented key is echoed back, so the endpoint cannot be used to
  enumerate valid keys.
- **Header hygiene** — the inbound key header is removed before forwarding; the stub's
  request journal proves it never arrives.

## When to use it

When your proxy serves more than one caller and each must be identified and controlled.
Use it as the authentication layer in front of any of the credential samples; the two
features (who gets in, which credential goes out) are independent.

## Run it

Docker (the upstream stub). No accounts.

```bash
cd samples/CallerApiKey
docker compose up -d          # the upstream stub on :8100
dotnet run
```

Rejected, with no key:

```bash
curl -si http://localhost:5087/api/data | head -1     # HTTP/1.1 401 Unauthorized
```

Accepted with the demo key (its hash is committed in `appsettings.json`; the key itself
lives only in this README and the smoke):

```bash
curl -s -H 'X-API-Key: demo-caller-key-2026' http://localhost:5087/api/data
```

```
upstream received the request
```

The stub never received `X-API-Key` — check its journal:

```bash
curl -s http://localhost:8100/__admin/requests | grep -c X-API-Key    # 0
```

To verify without a manual run, one cell per check drives the real host over real sockets
from `tests/CredProx.SampleSmokes` against the stub from `docker-compose.yml`:

```bash
dotnet test tests/CredProx.SampleSmokes --filter Sample=CallerApiKey
# or the one-line wrapper:
cd samples/CallerApiKey && ./smoke.sh
```

The cells: missing key → 401; wrong key → the same 401 with nothing about it echoed;
valid key → proxied 200; and the stub's own journal shows no request at `/api/data`
ever carried the key header — under its own name or the default caller header.

## Expected output

- No key: `HTTP/1.1 401 Unauthorized`, body a problem document with code
  `credprox.caller_unauthenticated`.
- Wrong key: the same 401, nothing about the presented key echoed back.
- Valid key: `upstream received the request`, and the stub's journal count of the key
  header is `0`.

## Configuration

```jsonc
"CredProx": {
  "CallerAuth": { "HeaderName": "X-API-Key" },        // default: X-CredProx-Key
  "Callers": {
    "demo-app": {
      "Keys": [
        { "KeyId": "key-1", "KeyHash": "secret:demoAppKeyHash" }   // sha256:<64 hex>
      ]
    }
  },
  "Secrets": { "demoAppKeyHash": "sha256:52f42591c2dee3d4099ed6b329b09a416c31c0c1e0f68a1d7db0f0e9b6f8e654" }   // env-inject the real one
}
```

## Production notes

Keep the hash in your secret store (env var `CredProx__Secrets__demoAppKeyHash` or a
vault secret — the key is camelCase so that variable name exports cleanly in bash, which
a hyphenated name would not), give every caller its own `KeyId`, and set `ExpiresAt` per
key to schedule rotation:

```jsonc
{ "KeyId": "key-2026", "KeyHash": "secret:demoAppKeyHash", "ExpiresAt": "2027-01-01T00:00:00Z" }
```

An expired key fails exactly like an unknown one. Hashes are of the raw key:
`sha256:$(printf %s "$KEY" | sha256sum | cut -d' ' -f1)`.

Caller *operation* allow-lists and rate limits (`Operations`, `Limits` under the caller)
are not shown here — see `samples/PerCallerCredentials` for per-caller credential
binding. ADP's example (`samples/ADP`) does **not** require a caller key; the two
features are independent.
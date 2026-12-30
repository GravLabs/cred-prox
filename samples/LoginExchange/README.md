# LoginExchange: session logins, per-environment partitions, allow-list

## What it shows

The vendor shape that has **no OAuth at all**: you POST a service account to a login
endpoint and get a session token back. Shown against a vendor-neutral WireMock stub
("acme") so the mechanism — not a vendor — is the subject:

- **`LoginExchange`** — form login (`user`/`password` fields), session id read from a
  JSON field of the response, attached **raw** (no `Bearer` prefix — the default
  `AttachPrefix` is empty, which is what session-cookie-style vendors expect).
- **Per-environment partitions** — the `{partition}` template in the login URL and the
  form user makes **one credential** serve many environments; each partition's session
  is cached separately.
- **The allow-list** — `Partition.Allowed` admits `uat` and `staging`; anything else
  (e.g. `prod`) is refused with a problem response **before any vendor call**.

## When to use it

- Your vendor authenticates with a **form login** and answers with a session token or
  cookie, not an OAuth token — the shape most legacy and enterprise APIs still use.
- One service account must serve **several environments** (uat, staging, …), each with
  its own login URL and account, and you want the environment named per request by a
  header, not by separate credentials.
- You want the environment set **fail-closed**: a value outside the allow-list is
  refused before the vendor is ever called.

## Run it

You need Docker (the WireMock stub on `:8101`). No accounts.

```bash
cd samples/LoginExchange
docker compose up -d
dotnet run
```

**UAT** — the caller names the environment, not a credential:

```bash
curl -s -H 'X-API-Env: uat' http://localhost:5101/acme/api/v1/timeoff
```

```
Acme stub received: Authorization = [redacted]
```

**Staging** — a different partition, a different session:

```bash
curl -s -H 'X-API-Env: staging' http://localhost:5101/acme/api/v1/timeoff
```

```
Acme stub received: Authorization = [redacted]
```

**Prod** — blocked by the allow-list, before any vendor call:

```bash
curl -si -H 'X-API-Env: prod' http://localhost:5101/acme/api/v1/timeoff | head -6
```

```
HTTP/1.1 400 Bad Request
content-type: application/problem+json
...
{"status":400,"title":"The requested partition is not allowed.","code":"credprox.partition_not_allowed"}
```

## Expected output

The session token is a secret, so response scrubbing redacts it from the caller's view —
the raw value is at the stub: `curl -s 'http://localhost:8101/__admin/requests' |
grep -A3 '"Authorization"'` shows `sess-uat-svc`. It came from a login exchange CredProx
ran first: `POST /acme/uat/login` with form user `uat-svc` (the `{partition}` template)
and the secret password; the `sessionId` field of the response is attached raw.

The partition difference is what the journal shows: `sess-staging-svc`, and one login
call per partition — each environment's session is cached separately. The prod request
never reaches the stub at all.

## Configuration

```jsonc
"CredProx": {
  "Destinations": { "acme": { "Template": "http://localhost:8101" } },
  "Credentials": {
    "acme": {
      "Type": "LoginExchange",
      "LoginEndpoint": "http://localhost:8101/acme/{partition}/login",
      "Method": "POST",
      "Form": { "User": "{partition}-svc", "Password": "secret:acme-password" },
      "Response": "JsonPath", "ResponseField": "sessionId",
      "DefaultLifetime": "01:00:00",
      "Partition": { "From": "header:X-API-Env", "Allowed": ["uat", "staging"] }
    }
  },
  "Secrets": { "acme-password": "demo-acme-password" }
}
```

The route carries `CredProx.Credential` metadata (`acme`); see `appsettings.json`. For a
vendor that wants `Authorization: Bearer <session>` instead of the bare token, set
`"AttachPrefix": "Bearer"` on the credential.

## Production notes

- The session is cached for `DefaultLifetime`; a second request for the same partition
  within the lifetime skips the login entirely.
- The password lives behind a `secret:` reference — never in the config file itself.
- Partition admission is fail-closed and exact: an unlisted environment is refused
  `400 credprox.partition_not_allowed` before any vendor call, and the refused value is
  never echoed back.
- Attachment is raw by design (empty `AttachPrefix`); set `AttachPrefix: Bearer` only
  when the vendor expects it.

## What just happened

Tracing `curl -H 'X-API-Env: uat' http://localhost:5101/acme/api/v1/timeoff`:

1. The route matches and names credential `acme`.
2. The credential declares a partition: CredProx reads `X-API-Env: uat` and checks it
   against `Allowed: ["uat", "staging"]` — admitted. (With `prod` the request stops here
   with a `credprox.partition_not_allowed` problem response; the vendor is never called.)
3. No cached session exists for partition `uat`, so CredProx runs the login exchange:
   `POST /acme/uat/login` with form fields `user=uat-svc` (template-expanded) and the
   resolved password, then reads `sessionId` from the JSON response and caches it for
   `DefaultLifetime`.
4. The forwarded request carries `Authorization: sess-…` (raw, per the empty
   `AttachPrefix`).
5. A second request for `uat` within the lifetime skips step 3 entirely — and a request
   for `staging` runs its own login, cached separately.

## Verify it

One test per behaviour above, driving the real host over real sockets from
`tests/CredProx.SampleSmokes` against the stub from `docker-compose.yml`:

```bash
dotnet test tests/CredProx.SampleSmokes --filter Sample=LoginExchange
# or the one-line wrapper:
cd samples/LoginExchange && ./smoke.sh
```

Attachment is proven twice per admitted partition — the caller's body carries the
redaction, the stub's own request journal carries the raw session — and the
prod partition is checked to be refused before any vendor call.
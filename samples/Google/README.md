# Google: a service-account JWT assertion

Callers reach CredProx with their own caller key; CredProx calls Google as a **service
account**: it signs an RS256 JWT assertion with the account's private key, exchanges it
at the Google token endpoint, and carries the resulting access token on the proxied
request. No Google-issued secret ever touches a caller's request, and the private key
lives only in a CredProx secret slot.

## What it shows

- **`JwtAssertion` + `Exchange: JwtBearerGrant` + `ScopeInAssertion: true`**: the built-in
  mints the claim set Google requires — `iss` (the service-account email), `scope`, `aud`
  (the token endpoint), `exp`, `iat` — with `scope` minted **inside the signed claim set**,
  the placement Google accepts (cited in `docs/vendors/google.md`, fetched 2026-11-24).
- **Identity wiring**: `JwtAssertion` ships in the `CredProx.Identity` package; the host
  references it and chains `.AddIdentity()` on `AddCredProx`. Without it, startup fails
  closed naming the credential type.
- **One read-only scope**: the config uses `drive.metadata.readonly`, so proving the round
  trip grants no write access anywhere.
- **The caller key is the front door**: callers present `X-CredProx-Key`; their own bearer
  is dropped before the call leaves — the stand-in refuses a request that carries both,
  so a served 200 proves the drop.
- **Mint-once cache**: repeated proxied calls reuse the exchanged access token; the
  stand-in's `/__minted` counter stays at 1 across them.
- **Drive wants `?fields=user`**: Drive refuses `about.get` without a `fields`
  parameter (400, reason `required`, location `fields`), so every about request here carries `?fields=user` and the stand-in answers
  the same refusal without it.

## When to use it

You call Google APIs as a service account and want the account's private key held by
CredProx alone, with callers authenticating by their own caller key.

## Run it

The offline run needs no Google account and makes no billable call:

```bash
cd samples/Google
./smoke.sh        # the Google sample tests and the shared stamp test
```

The stand-in (`StubApi/`) verifies the RS256 assertion against a planted public key,
refuses a wrong scope with `invalid_grant`, and counts mints on `/__minted` and calls on
`/__calls`. The signing key pair is generated per run and never committed or printed.

## Configuration

The host ships no `appsettings.json`: every CredProx key comes from the environment, laid
out exactly as the config block in [docs/vendors/google.md](../../docs/vendors/google.md#credprox-config).
The offline tests and a live run use the same host and differ only in the values they export.

## Production notes

- Keep the service-account private key in your secret store and reference it as
  `secret:<name>`.
- Google caps an assertion's lifetime at one hour, and `aud` is the token endpoint, not the
  API host. The vendor guide's [gotchas](../../docs/vendors/google.md#gotchas) cover these
  and domain-wide delegation.

## Verify it

```bash
dotnet test tests/CredProx.SampleSmokes --filter "Sample=Google|Sample=Stamp"
```

A live test in `tests/CredProx.LiveTests` (`GoogleLiveTests`) runs against Google only when
you arm it; see [docs/live-testing.md](../../docs/live-testing.md).

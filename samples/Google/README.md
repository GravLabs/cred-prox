# Google APIs (service-account JWT assertion)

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
  parameter (400, reason `required`, location `fields` — proven by the first live
  run), so every about request here carries `?fields=user` and the stand-in answers
  the same refusal without it.

## Run it

The offline shape needs no Google account and makes no billable call:

```bash
cd samples/Google
./smoke.sh        # offline cells: the Google sample cells + the shared stamp cell
```

The stand-in (`StubApi/`) verifies the RS256 assertion against a planted public key,
refuses a wrong scope with `invalid_grant`, and counts mints on `/__minted` and calls on
`/__calls`. The signing key pair is generated per run and never committed or printed.
The live cell lives in `tests/CredProx.LiveTests` (`GoogleLiveTests`) and runs only when
the central live env file arms it; the live-acceptance slots in `docs/vendors/google.md`
stay empty until a live run is recorded.

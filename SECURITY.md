# Security policy

CredProx is a credential-handling reverse proxy: it holds vendor secrets, issues and caches
tokens, and decides which caller may reach which upstream. Security problems here are taken
seriously even though the project is pre-1.0.

## Reporting a vulnerability

Report security issues **privately** through GitHub's private vulnerability reporting:
<https://github.com/GravLabs/cred-prox/security/advisories/new> (the repository's
**Security** tab, then **Report a vulnerability**). Only the maintainers see the report, and
the fix and its disclosure are coordinated with you in the advisory before anything is public.

- Describe the weakness and its impact, with the smallest reproduction you can.
- **Never include real secrets** — vendor tokens, client secrets, caller keys, Key Vault
  URLs with SAS tokens — in a report or an issue. Use placeholders (`<client-secret>`) in
  config excerpts and logs. This applies to non-security issues too.
- Please do not open a public issue for a vulnerability. Ordinary bugs go to
  <https://github.com/GravLabs/cred-prox/issues>.

This is a small project without a formal embargo process; disclosure timing is agreed with
the reporter in the advisory.

## Supported versions

| Version | Supported |
|---|---|
| The latest release (see the [CHANGELOG](CHANGELOG.md)) | ✅ fixes land on `main` and ship in the next release |
| Older releases | ❌ upgrade to the latest release |

There are no backport branches yet. Fixes ship forward.

## What counts as a vulnerability

The security boundaries CredProx promises (plan §3, §5.2):

- **Secret scoping** — a credential can only resolve the `secret:` references its
  configuration declares; one credential must not read another's secrets.
- **Secret non-leakage** — secret values never appear in logs, error messages, audit
  records, or exception text.
- **Caller authentication** — caller API keys are compared in constant time; an
  unauthenticated or unknown caller gets no upstream request; operation allow-lists are
  enforced fail-closed.
- **Destination allow-lists** — a templated destination cannot be steered outside its
  declared allow-list (including via encoded or normalised path/host tricks).
- **Header hygiene** — inbound `Authorization` and caller keys are not forwarded to
  upstreams; injected credential headers replace, never duplicate.
- **Token cache isolation** — cache entries are keyed per credential and partition; one
  partition never receives another's token.

Anything that breaks one of these is a vulnerability even if it "only" works from a
maliciously crafted configuration.

## Out of scope

- Attacks on the host machine or the configuration store you put CredProx in front of.
- Vulnerabilities in dependencies (YARP, .NET) — report those upstream; CredProx updates
  its dependencies through normal servicing.
- Hardening advice for your deployment (that lives in the sample READMEs and in
  [docs/secure-hosting.md](docs/secure-hosting.md)).

# Security policy

This page explains how to report a security problem in CredProx, which versions receive
fixes, and which security promises a report can hold CredProx to.

CredProx is a reverse proxy that handles credentials: it holds vendor secrets, fetches and
caches tokens, and decides which caller may reach which upstream. Security reports are
handled with priority, although the project is pre-1.0.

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
| The latest release (0.21.x; see the [CHANGELOG](CHANGELOG.md)) | Yes. Fixes land on `main` and ship in the next release. |
| Older releases | No. Upgrade to the latest release ([upgrading guide](docs/upgrading.md)). |

There are no backport branches. Fixes ship forward.

## What counts as a vulnerability

CredProx promises these security boundaries:

- **Secret scoping** — a credential can only resolve the `secret:` references its
  configuration declares; one credential must not read another's secrets.
- **Secret non-leakage** — secret values never appear in logs, error messages, audit
  records, or exception text.
- **Caller authentication** — caller API keys are compared in constant time; an
  unauthenticated or unknown caller gets no upstream request; operation allow-lists are
  enforced fail-closed.
- **Destination allow-lists** — a templated destination cannot be steered outside its
  declared allow-list (including via encoded or normalised path/host tricks).
- **Header hygiene** — caller keys are never forwarded to upstreams, and the caller's own
  `Authorization` and `Cookie` are not forwarded unless a route explicitly opts out;
  injected credential headers replace, never duplicate.
- **Response scrubbing** — a credential CredProx injected does not reach the caller in a
  text-like response body, header value or trailer value. The documented limits are in
  [What scrubbing can inspect](docs/production.md#what-scrubbing-can-inspect).
- **Token cache isolation** — cache entries are keyed per credential and partition; one
  partition never receives another's token.

Anything that breaks one of these is a vulnerability even if it "only" works from a
maliciously crafted configuration.

## Out of scope

- Attacks on the host machine or the configuration store you put CredProx in front of.
- Vulnerabilities in dependencies (YARP, .NET) — report those upstream; CredProx updates
  its dependencies through normal servicing.
- Hardening advice for your deployment; see [Secure hosting](docs/secure-hosting.md) and
  the sample READMEs.

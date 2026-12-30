# Documentation index

User documentation for CredProx. For the whole set in one file, see
[llms-full.txt](../llms-full.txt) at the repository root; the short index is
[llms.txt](../llms.txt).

## Start here

- [README](../README.md) — what CredProx is and the quick start.
- [Architecture](architecture.md) — the request path, the token cache, live reload
  and the completeness hold.

## Reference

- [Configuration reference](reference/configuration.md) — every configuration key,
  its type, default and allowed range. Generated from the code.
- [Error catalogue](reference/errors.md) — every problem code, its status, meaning,
  typical cause and fix.

## Running it

- [Production notes](production.md) — running CredProx in production.
- [Secure hosting guide](secure-hosting.md) — network isolation, outbound
  restriction, TLS, host identity, endpoint protection, rotation, logging, rate
  limits, container hardening, patching and monitoring.
- [Upgrading](upgrading.md) — moving between versions.
- [Extending](extending.md) — custom credentials, plugins and presets.

## Operations

- [Credential rotation](operations/credential-rotation.md) — rotating the secrets
  and keys CredProx holds.
- [Metrics](operations/metrics.md) — the metrics CredProx exports and what they mean.
- [Benchmarks](benchmarks.md) — measured overhead and allocation behaviour.

## Vendors

- [Vendor guides](vendors/README.md) — per-vendor setup for the supported vendors:
  ADP, Atlassian, GitHub Apps, Google, Microsoft Graph, OpenAI, Salesforce,
  ServiceNow, Slack, Stripe and Workday.

## Live testing

- [Live testing](live-testing.md) — how the live validation runs work.

Internal project records (the milestone plan, testing reports, evaluation notes,
owner decisions and the live validation report) live under [project/](project/)
and are not part of the user documentation.
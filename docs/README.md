# Documentation index

This is the map of the CredProx documentation. Each entry says what the page is for.
To load the whole user documentation in one file, use
[llms-full.txt](../llms-full.txt); [llms.txt](../llms.txt) is the short index.

## Get started

- [README](../README.md): what CredProx is, how to install it and the quick start.
- [Samples](../samples/README.md): runnable hosts, one per credential shape and
  deployment shape.
- [Vendor guides](vendors/README.md): a tested configuration block for each supported
  vendor (ADP, Atlassian, GitHub Apps, Google, Microsoft Graph, OpenAI, Salesforce,
  ServiceNow, Slack, Stripe and Workday).

## Run in production

- [Production checklist](production.md): what CredProx does at startup, on reload and per
  request, and the settings an operator must choose.
- [Secure hosting](secure-hosting.md): the network, identity, endpoint and container
  hardening around the host.
- [Credential rotation](operations/credential-rotation.md): how to rotate the secrets,
  certificates and caller keys CredProx holds.
- [Metrics](operations/metrics.md): every instrument CredProx exports, with its tags.
- [Observability](operations/observability.md): overhead, refusals, reloads, redactions,
  tracing and the charts that matter.
- [Upgrading](upgrading.md): what to change, version by version.
- [Consumer compatibility](consumer-compatibility.md): the supported frameworks, and how
  the packages behave in real consumer projects.
- [Testing on Windows](testing-on-windows.md): a hands-on checklist for a Windows machine,
  from the test suites to IIS, a Windows service, certificates and live reload.
- [Benchmarks](benchmarks.md): measured proxy overhead and allocations, and how to
  reproduce them.

## Reference

- [Configuration reference](reference/configuration.md): every configuration key with its
  type, default and allowed values. Generated from the code.
- [Error catalogue](reference/errors.md): every problem code with its status, meaning,
  likely cause and fix.
- [Architecture](architecture.md): the request pipeline, the token cache, live reload and
  the completeness hold.

## Extend

- [Extending CredProx](extending.md): custom credential types, plugins and presets.
- [Code standards](code-standards.md): the rules every change to the code follows.
- [Contributing](../CONTRIBUTING.md): how to build, test and submit a change.
- [Live testing](live-testing.md): how to run the opt-in tests against real vendors and
  Azure.

## Project

- [Changelog](../CHANGELOG.md): what changed in each release.
- [Security policy](../SECURITY.md): how to report a vulnerability and what CredProx
  promises.
- [Architecture decision records](adr/): the design decisions and the reasons for them.
- [Project records](project/): the plan, test reports, evaluation notes and design notes.
  These are working records, not user documentation.

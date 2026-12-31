# WorkloadIdentityFederation: outside Azure, still holding no secret

## What it shows

Your service does not run in Azure — it runs in GitHub Actions, on a Kubernetes
cluster, in another cloud — and the API it must reach is Entra-protected. Managed
identity does not exist there, so the usual answer is an app secret: a value that
must be stored, rotated, and can leak. Workload identity federation removes the
secret: the platform you run on already holds a signed identity token (GitHub's
OIDC token, the pod's projected service-account token), and an Entra app
registration configured with a **federated credential** trusts that token directly.
CredProx drives the exchange with `CredProx.Azure`'s `TokenCredential` type: the
host supplies one `Azure.Identity` credential, and CredProx acquires the access
token per request, caches it, and attaches it — the caller and your code never
touch either token.

```text
   your host (GitHub Actions runner, AKS pod, …)
   ┌──────────────────────────────────────────────────────────┐
   │  caller ──► CredProx host ──► vendor (Entra-protected)    │
   │                  │                                       │
   │      TokenCredential (CredProx.Azure)                    │
   │                  │ 1. platform token (no secret):        │
   │                  │    GitHub OIDC service  or            │
   │                  │    AZURE_FEDERATED_TOKEN_FILE (AKS)   │
   │                  │ 2. client_assertion grant             │
   │                  ▼                                       │
   │            Entra ID ── trusts the platform issuer via    │
   │                    a federated identity credential       │
   │                    (audience api://AzureADTokenExchange) │
   │                  │ 3. access token for Scope             │
   │                  └──► attached: Authorization: Bearer …  │
   └──────────────────────────────────────────────────────────┘
```

The vendor credential is plain config — only the two keys `TokenCredential` owns:

```jsonc
"CredProx": {
  "Credentials": {
    "wif": {
      "Type": "TokenCredential",
      "Scope": "api://credprox-wif-demo/.default"
    }
  }
}
```

and the host picks the credential shape once, from `Wif__Platform`
([Program.cs](Program.cs)): `github-actions` builds a
`ClientAssertionCredential` whose callback fetches the runner's OIDC token from
`ACTIONS_ID_TOKEN_REQUEST_URL` / `ACTIONS_ID_TOKEN_REQUEST_TOKEN` for the audience
`api://AzureADTokenExchange`; `aks` builds a `WorkloadIdentityCredential`, which
reads the token file the AKS workload-identity injector mounts at
`AZURE_FEDERATED_TOKEN_FILE`. Sources:
[Azure.Identity credentials](https://learn.microsoft.com/dotnet/api/azure.identity.workloadidentitycredential),
[Entra workload identity federation](https://learn.microsoft.com/entra/workload-id/workload-identity-federation),
[GitHub's Azure federation guide](https://docs.github.com/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-azure).

## When to use it

- Your service runs **outside Azure** (GitHub Actions, AKS, another cloud) and must
  reach an Entra-protected API, and you refuse to store an app secret.
- You want the platform's own signed identity token — GitHub's OIDC token, the pod's
  projected service-account token — exchanged for an Entra access token through a
  federated credential, with neither token ever touching your code.
- You want a **multi-tenant** Entra app reachable from another tenant's workload the
  same secretless way.

## Run it

Offline check:

```bash
./smoke.sh
```

On Windows the host trusts the stand-in through the certificate store, not
`SSL_CERT_FILE` (an OpenSSL-only variable). For the tests, set the opt-in
`$env:CREDPROX_TEST_TRUST_STANDIN = '1'` — the test then adds the minted
stand-in certificate to your user's root store for the run and removes it
afterwards. For a manual run, import the stand-in PEM and remove it afterwards:

```powershell
Import-Certificate -FilePath stub-cert.pem -CertStoreLocation Cert:\CurrentUser\Root
Get-Item Cert:\CurrentUser\Root\<thumbprint> | Remove-Item
```

The tests ([tests/CredProx.SampleSmokes](../../tests/CredProx.SampleSmokes)) drive
a stand-in world: a local OIDC stand-in issues the platform token (signed with a
key generated fresh per run — the private half is never committed), and a stand-in
Entra endpoint verifies the presentation the way the real verifier does — RS256
signature, issuer, audience, lifetime — before exchanging it.

For the live demo, set up first (see the two setup sections below), then run the
workflow. `Wif:Authority` redirects Entra's authority host for the offline run (the
tenant is composed on top of it); real runs leave it unset.

## Expected output

The tests prove: the platform token is presented as the client assertion (the
stand-in's own witness of the last assertion), the exchanged access token reaches the
vendor byte-exact, the caller sees neither token (the echoed header is redacted by the
response scrubber), an expired or wrong-audience platform token fails the call closed
with `502 credprox.credential_unavailable` and the vendor's journal proves no call
left, and the exchanged token is cached across calls.

## Configuration

The credential is the two-key `TokenCredential` block above; the platform shape is
chosen by `Wif__Platform` (`github-actions` or `aks`). The live demo's app
registration, federated credential and role assignment are minted by
`scripts/live-workload-identity.sh` (`create` / `destroy` / `--dry-run`): app
`credprox-m60-wif-demo`, a federated identity credential with issuer
`https://token.actions.githubusercontent.com`, subject
`repo:GravLabs/cred-prox:environment:workload-identity-demo`, audience
`api://AzureADTokenExchange`, plus **Storage Blob Data Reader** on your storage
account.

## Setup for GitHub Actions (the live demo)

One app registration, one federated credential, one data-plane role — no secret
anywhere. The subject uses the **environment** form, not the bare-ref form: the
runner stamps the environment the job actually ran under, and the environment can
gate approvals — a ref subject is steerable by whoever can push a branch. The
workflow must therefore declare `environment: workload-identity-demo`.

On the repo: create the `workload-identity-demo` environment (protect it as you
see fit) and set the `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` (the created app's id)
and `WIF_STORAGE_ACCOUNT` variables. Then
[workload-identity-demo.yml](../../.github/workflows/workload-identity-demo.yml)
(`workflow_dispatch` only, `id-token: write` on the job) starts the host on the
runner and lists the storage containers through it — storage blob list is the
target because it needs no directory permission at all. Third-party actions would
have to be pinned to full SHAs; the demo deliberately uses only GitHub-owned ones.

## Setup for AKS

Install the AKS OIDC federation addon on the cluster, create the cluster's
federated identity (issuer `https://<cluster-oidc-issuer>`, subject
`system:serviceaccount:<namespace>:<service-account>`), and associate it with an
app registration — [AKS workload identity](https://learn.microsoft.com/azure/aks/workload-identity-overview).
The injector then mounts `AZURE_FEDERATED_TOKEN_FILE` and sets
`AZURE_TENANT_ID` / `AZURE_CLIENT_ID` into the pod; run the host with
`WIF__PLATFORM=aks` and nothing else. The same `TokenCredential` config works
unchanged — the pod's platform token is simply the other shape of "platform's own
identity".

## Cross-tenant note

A **multi-tenant** Entra app can be reached from another tenant's workload the
same secretless way: the federated credential trusts the external platform issuer,
so a GitHub Actions workflow in your org can obtain a token for an app registered
in a partner tenant that lists that issuer and subject. The token comes from the
workload's tenant (or the personal-tenant fallback Entra uses); the resource
tenant's consent on the app still governs what the token can do. What federation
changes is only the credential: no secret crosses the tenant boundary, and one
compromised platform still presents only the one subject its issuer stamps.

## Production notes

- Fail closed: an expired or wrong-audience platform token answers
  `502 credprox.credential_unavailable` and the vendor's journal proves no call left.
- Use the **environment** subject form for GitHub Actions, not the bare-ref form —
  a ref subject is steerable by whoever can push a branch.
- The exchanged token is cached across calls; the caller and your code never see
  either token (the echoed header is redacted by the response scrubber).
- Live-run teardown: destroy afterwards with `scripts/live-workload-identity.sh
  destroy` — it deletes the app by the id recorded at create (never by display
  name), drops the role assignment on the recorded scope, removes the storage
  account only if this run minted it and it holds no containers, and a failed
  read-back keeps the recorded handoff on disk so the retry can finish the job
  instead of losing the proof of what it may delete. The deletes run before the
  read-back, so a failed destroy can leave the app in place with the storage
  account already gone; the retry then finishes the app. If create stopped
  part-way (no app id or account recorded), destroy deletes nothing, lists what
  the handoff holds and exits non-zero.

## Live run

Run `scripts/live-workload-identity.sh create` once from an `az`
session with rights on the target subscription, then dispatch the workflow. Destroy
afterwards with `scripts/live-workload-identity.sh destroy`.
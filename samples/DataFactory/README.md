# Data Factory: the factory holds no vendor secret

## What it shows

The data-engineer setup: an Azure Data Factory pipeline ingests two APIs with awkward
sign-in, using a plain RestService linked service and Copy activities. The factory
authenticates with **its own managed identity**; CredProx performs every vendor
authentication. No vendor secret ever lives in the factory — no Key Vault reads in the
pipeline, no Function-app glue, no shared service account.

- **The caller is the factory identity.** The linked service presents the factory's Entra
  token (`ManagedServiceIdentity`, audience = the gateway registration's client id).
  CredProx validates it as a caller token (`MaxTokenAge` 15 minutes), maps its client id
  to the `factory-pipeline` caller, and the app role decides which routes open.
- **`/records` — the form-login vendor.** `LoginExchange`: the gateway posts the login
  form once, reads `sessionId` from the JSON reply, and replays it as the session
  credential; the paging across pages is plain Copy pagination at the factory.
- **`/orders` — the mTLS vendor.** OAuth client credentials with Basic client auth over
  one named connection, whose client certificate is presented on the **token call and the
  API calls** (the same arrangement as the ADP page).
- **The caller sees no vendor secret.** Session id, client password and bearer are
  attached upstream and scrubbed downstream; the cells witness what the vendor really
  received and what the caller really did not.
- **Offline, the certificate requirement is real.** nginx with `ssl_verify_client on`
  fronts the mTLS vendor on both the token path and the API path, so a certificate-less
  connection is refused at the front, not merely unused.

## How it fits together

```text
ADF Copy activity
  |  factory managed-identity token (audience = gateway client id, app role)
  v
CredProx gateway :5109
  |-- /records --> session vendor :8108     (LoginExchange -> sessionId, three pages)
  |-- /orders ---> nginx :8445 --> mTLS vendor :8109
                   ssl_verify_client on     (client credentials + client cert, both hops)
  ^
  OIDC issuer stand-in :8107 serves discovery; the smoke fixture registers its key
```

## When to use it

When an Azure Data Factory (or any managed-identity caller) must reach vendors with
awkward sign-in — form login, mTLS — and the factory itself should hold no vendor secret,
no Key Vault read and no glue code.

## Run it

Docker. No accounts, no real certificates — `./generate-certs.sh` mints a sample CA and
everything hanging off it.

```bash
cd samples/DataFactory
./generate-certs.sh           # sample CA, nginx server cert, factory client certificate
docker compose up -d          # issuer :8107, session vendor :8108, nginx mTLS front :8445
ASPNETCORE_ENVIRONMENT=Development \
  SSL_CERT_FILE=$PWD/certs/ca.crt dotnet run     # the gateway, on :5109
```

The caller sends no credential:

```bash
curl -si http://localhost:5109/records | head -1
# HTTP/1.1 401 — the factory's managed identity is the only door
```

An authorised call needs a caller token the issuer stand-in vouches for; the smoke
fixture mints one per run (it posts its public key to the issuer's `/jwks`). To watch the
authorised paths end to end, including what the vendors witness, run the cells:

```bash
./smoke.sh
```

## Expected output

The untokened call answers `401` — there is no anonymous door. The authorised runs land
every record: pages 1 to 4 (the last is the empty page that ends the loop), the vendors
witness their own session credential and bearer, and the caller sees neither.

## Configuration

```jsonc
"CredProx": {
  "CallerToken": {
    "Authority": "https://login.microsoftonline.com/<tenant>/v2.0",
    "Audience": "DEMO-GATEWAY-CLIENT-ID", "MaxTokenAge": "00:15:00"
  },
  "Callers": { "factory-pipeline": {
    "TokenClientIds": [ "<the factory identity's client id>" ],
    "Operations": [ { "Name": "read-records", "Route": [ "records" ],
                      "Methods": [ "GET" ], "Paths": [ "/records" ] } ] } },
  "Credentials": {
    "sessionVendor": { "Type": "LoginExchange",
      "LoginEndpoint": "https://vendor-session.example.com/vendor/login",
      "Form": { "User": "pipeline-reader", "Password": "secret:sessionVendorPassword" },
      "Response": "JsonPath", "ResponseField": "sessionId" },
    "mtlsVendor": { "Type": "OAuthClientCredentials",
      "ClientAuthentication": "BasicHeader",
      "TokenEndpoint": "https://vendor-mtls.example.com/oauth/token?api-version=2024-11",
      "Connection": "vendor-mtls" }
  },
  "Connections": { "vendor-mtls": { "ClientCertificate": "secret:vendorClientCert" } }
}
```

`appsettings.json` carries the same values with pointers; `appsettings.Development.json`
repoints every one of them at the local stand-ins.

## Production notes

### Deploying for real

`infra/main.bicep` places the whole kit — gateway, both stand-ins, ADLS Gen2, the data
factory with its linked services, datasets and pipeline — in one resource group. There is
exactly one public door: the gateway, gated by the Entra caller token and the app role —
Data Factory's AutoResolve integration runtime reaches it from outside the environment, so
the gateway cannot hide behind an internal listener. The vendor stand-ins have no public
ingress; the gateway addresses them inside the environment by app name and exposed port,
and the factory holds nothing beyond Storage Blob Data Contributor. That public door's
first defence has an offline witness already: the cell
`EveryRoute_WithoutAnyToken_IsRefusedWith401` proves no route answers an anonymous
request. `infra/datafactory-app.sh` mints the Entra side (app registration, the two app
roles, the factory's role assignment).

The sample's own `Dockerfile` and `infra/standins/` build the three images.
`infra/deploy-note.md` carries the apply order and the identity readbacks. The kit was
deployed and run end to end on 2026-12-02 (see Verified live below); the deploy fixed
seven template and script defects that offline proof could not see, all recorded in the
deploy note.

A private alternative exists — a Managed VNet integration runtime with private endpoints
would let the gateway stay internal — but the kit deliberately does not build it: the
Entra-gated external door is the design.

### Verified live

On 2026-12-02 the kit was deployed to one resource group in Central US and the pipeline
was run with the factory's own managed identity. Results:

- `PL_CredProxImport` succeeded. Both Copy activities walked pages 1 to 4 (the last is
  the empty page that ends the loop) and landed every record in ADLS Gen2: `r1`–`r9`
  through the session-login vendor and `o1`–`o9` through the OAuth-plus-client-certificate
  vendor. The landed files carry only the vendor's data; no session id, token or
  certificate reaches the factory.
- The gateway's public door refuses without the factory's token: an anonymous request and
  a token issued for another API (Azure Resource Manager) both got `401` with
  `credprox.caller_unauthenticated`.
- The mTLS stand-in refused a certificate-less handshake inside the environment
  (`alert bad certificate`), so the certificate check really happens at the container
  behind `transport: 'tcp'`; the gateway's own calls carried the certificate on both
  hops, or no order would have arrived.

Not verified live: a token from an identity that lacks the app role (the offline cells
cover it), and importing the `adf/` files through the portal (the deploy used
`main.bicep`).

## Verify it

Fourteen cells, green with no cloud and no keys: thirteen `Sample=DataFactory` cells plus
one guard — the command below adds the host-port uniqueness cell, while `./smoke.sh` (the
per-page entry point) runs the same thirteen plus the loaded-library stamp cell instead:
`dotnet test tests/CredProx.SampleSmokes --filter "Sample=DataFactory|Sample=PortUniqueness"`.

Refusals first:

| Cell | What it proves |
|---|---|
| `EveryRoute_WithoutAnyToken_IsRefusedWith401` | there is no anonymous door |
| `ValidClient_WithoutRoles_IsRefusedWith403` | a token without the app role opens no route |
| `WrongAudience_IsRefusedWith401` | a token minted for another audience is refused |
| `UnlistedClient_IsRefusedWith401` | a client id outside `TokenClientIds` is refused |
| `MtlsFront_RefusesTheCertificatelessConnection` | the certificate really is enforced at the front |
| `Records_SignInOnce_PagesThrough_VendorSeesItsSessionCredential` | one sign-in, pages through, vendor holds its own session id |
| `Records_CallerSeesNoVendorSecret` | neither the password nor the session id reaches the caller |
| `Orders_BothHopsPresentTheClientCertificate_AndBearerArrives` | the certificate rides both hops; the bearer arrives |
| `Orders_CallerSeesNoVendorSecret` | neither the client secret nor the bearer reaches the caller |
| `AdfArtifacts_EveryFileParses` | every shipped ADF artifact is valid JSON |
| `GatewayLinkedService_IsManagedIdentityForTheHostAudience` | the linked service authenticates as the factory, for this audience |
| `Pipeline_CopySources_CarryRealPaginationRules` | the Copy sources carry working pagination rules |
| `AdfArtifacts_CarryNoSecretShapedValues` | no secret-shaped value anywhere in the artifacts |
| `EveryHostPortBelongsToExactlyOneSample` | these ports collide with no other example |
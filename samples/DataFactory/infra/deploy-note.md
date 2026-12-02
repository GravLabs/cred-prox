# Deploying the Data Factory example

The kit is proven offline (`az bicep build`, `bash -n`, the three images
build and the stand-ins start locally) and was deployed and run end to end
on 2026-12-02; see "Verified live" below. The offline proof never calls
Azure.

## Order of operations

1. Build the three images. The host image consumes the packed packages, so
   pack first; `./generate-certs.sh` writes the public sample CA that both the
   host image (system trust store) and the stand-in images (server keystore)
   need:

   ```
   ./generate-certs.sh                     # once, writes certs/ (public sample PKI)
   dotnet pack src/CredProx -c Release -o artifacts/packages
   dotnet pack src/CredProx.Abstractions -c Release -o artifacts/packages
   dotnet pack src/CredProx.Identity -c Release -o artifacts/packages
   dotnet pack src/CredProx.Operations -c Release -o artifacts/packages
   docker build -f samples/DataFactory/Dockerfile \
     -t <reg>/credprox-factory-host .                          # from the repo root
   ```

   and from the sample directory:

   ```
   docker build -f infra/standins/session/Dockerfile -t <reg>/vend-session .
   docker build -f infra/standins/mtls/Dockerfile    -t <reg>/vend-mtls .
   ```

   The host image puts `certs/ca.crt` into the system trust store via
   `update-ca-certificates`. It does not set `SSL_CERT_FILE`: on Linux .NET
   that variable replaces the whole system bundle, which would break TLS to
   Entra (the caller-token metadata endpoint) and to storage. If the apps are
   deployed under names other than the bicep defaults, regenerate
   `certs/standin.crt` and `certs/standin.p12` with matching SANs first (edit
   `STANDIN_SAN` in `../generate-certs.sh`). Pushing the three images to a
   registry the environment can pull from is its own step.

2. Mint the Entra registration first, because its client id is the
   gateway's audience:

   ```
   infra/datafactory-app.sh --dry-run create   # prints the plan, calls nothing
   infra/datafactory-app.sh create
   ```

   The registration is single tenant, its identifier is `api://<appId>` (the
   form every tenant accepts) and it asks for v2 access tokens. A v2 token's
   `aud` is the API's client id, a GUID, so `callerAudience` (and the linked
   service's `aadResourceId`) is that client id; the script writes it to its
   scratch folder. `create` is re-runnable: it reuses the registration it
   finds by name.

3. Create a registry and a user-assigned identity with `AcrPull` on it, push
   the three images, then deploy the group with a 0600 parameters file
   (`--parameters @file`) holding the registry, the pull identity's resource
   id, the images, `callerAuthority`
   (`https://login.microsoftonline.com/<tenant>/v2.0`), `callerAudience`, the
   two stand-in passwords and the base64 passwordless client PFX. Secrets on
   the command line would land in shell history and `ps`.

   ```
   az deployment group create -g <group> -f infra/main.bicep -p @params.json
   ```

   The gateway is the kit's one public listener (Data Factory's AutoResolve
   integration runtime reaches it from outside the environment); it admits no
   anonymous caller, and with the empty `factoryClientId` default it admits no
   caller at all until step 4. The two stand-ins have no public ingress.

4. Close the loop. A system-assigned identity's client id is its service
   principal's `appId`:

   ```
   PID=$(az datafactory show -g <group> -n <factory> --query identity.principalId -o tsv)
   FACTORY_MI_OBJECT_ID=$PID infra/datafactory-app.sh create   # assigns both roles
   az ad sp show --id $PID --query appId -o tsv                # -> factoryClientId
   ```

   Add `factoryClientId` to the parameters file and run the same deployment
   again; then start `PL_CredProxImport`.

5. Run `infra/datafactory-app.sh destroy` and delete the resource group to
   take the example apart.

## Fixed by the live run

The first deploy (2026-12-02) found what offline proof could not:

- Consumption container apps accept only fixed CPU/memory pairs: the gateway
  runs at 0.5 vCPU / 1 GiB, each stand-in at 0.25 vCPU / 0.5 GiB.
- A container app pulls with a user-assigned identity only when that identity
  is attached to the app, so the template attaches the pull identity.
- Naming `AutoResolveIntegrationRuntime` in `connectVia` fails on a fresh
  factory ("Could not get integration runtime details"); the template omits it
  and the default runtime applies.
- The landing datasets use the documented `typeProperties.location` shape.
- YARP's section is the root `ReverseProxy`, not `CredProx:ReverseProxy`; the
  gateway refused to start on the unknown key.
- The pagination `RANGE` start is the value of the first request too: a start
  of 2 skipped page 1. It starts at 1.
- The registration script registered for personal accounts, asked for a fixed
  `api://` name and was not re-runnable; it is now single tenant, uses
  `api://<appId>` with v2 tokens, and reuses what it finds.

## Verified offline

- `az bicep build` of this file's template exits 0 (quoted in the leg log).
- Every property shape used in `main.bicep` carries a Microsoft Learn
  citation in the importable artifacts under `../adf/`.
- The offline smoke suite (`../smoke.sh`) proves the gateway's auth behaviour
  against local stand-ins: pages, credentials at the vendor, refusal shapes.
- The caller-token environment name this template sets binds to index zero of
  the caller's token client list (a library battery cell carries the exact
  string, so template and binder cannot drift apart silently).
- The three images build locally with no push (exit lines quoted in the leg
  log); the WireMock flags the stand-in images pass are those this image
  version's own `--help` names.
- The stand-in containers start and serve, measured not argued: https answers
  by app name verified against the sample CA, a client without the CA and a
  wrong hostname are both refused at the TLS layer, the mTLS stand-in refuses
  a certificate-less handshake, and its token mapping answers only when both
  the client certificate and the Authorization header are present - without
  the header the request comes back unmatched.
- The script's `--dry-run` is verified dry with a stub az on PATH: every
  mutating command stays inside the run wrapper, and the role JSON it prints
  for the app-roles PATCH parses as JSON.

## Verified live (2026-12-02)

- AutoResolve reaches the external gateway; both Copy activities landed all
  nine records and nine orders (pages 1 to 4).
- `transport: 'tcp'` delivers the handshake to the mTLS stand-in: a
  certificate-less call from inside the environment was refused with
  `alert bad certificate`.
- Anonymous and wrong-audience calls to the gateway get `401`.

## Still unverified

- Importing the `../adf/` files through the portal (the live run deployed
  `main.bicep`; the importable linked services still name `connectVia`
  AutoResolve, which portal-authored factories accept but a fresh ARM deploy
  did not).
- A token from an identity without the app role (offline cells cover it).

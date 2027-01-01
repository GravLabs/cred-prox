# Secure hosting

This page explains how to run a CredProx host so the secrets it holds stay inside it.
It covers the machine, the network, the identity and the process around the library.
What the library itself does at startup, on reload and per request is in the
[Production checklist](production.md).

CredProx validates every `CredProx:*` key at startup, so a misspelled key fails the
deploy. It does not validate host settings that the samples read themselves, such as
`KeyVault__Uri`, `WIF__PLATFORM` and `AZURE_CLIENT_ID`. A mistyped `KeyVault__Uri`
silently skips the vault, and `secret:` references then fall back to plain
configuration. After a deploy, check these names (with the double underscore) in the
running environment. Then send one request through a route whose secret exists only in
the vault: it succeeds only if the vault was read.

## Checklist

- [ ] The host listens only where it should: internal ingress, or a public listener
      behind a TLS-terminating edge you control.
- [ ] Outbound traffic is restricted to the vendor destinations the config names.
- [ ] TLS is on for every leg that leaves the host; forwarded headers are trusted only
      from the edge that sets them.
- [ ] The host has an identity (managed identity, workload identity federation) and
      uses it instead of a stored secret wherever the platform offers one.
- [ ] `/health` and the metrics endpoint are not public, or are authenticated.
- [ ] Secrets come from a secret source with an explicit reload interval, and rotation
      has been rehearsed.
- [ ] Audit logging is on, with retention and a sink that cannot block the request path.
- [ ] Rate limits and the kill switch are configured for every cluster and every caller.
- [ ] The container runs as a non-root user with a read-only filesystem and no shell.
- [ ] Dependencies are watched daily and patched; the health probes watch certificates.
- [ ] The rejection metrics are monitored: throttled, killed, circuit-opened, refused.

## Network isolation

The proxy is a door between your callers and the vendors. Make it a door, not a wall
with a window:

- **Ingress**: bind the host to the interface the platform exposes and keep the public
  surface minimal. On Azure Container Apps, internal-only ingress (`external: false`)
  limits the proxy to the Container Apps environment and its virtual network: every
  app in that environment, and anything else in the network, can reach it. That is why
  every route also requires caller keys (below). The `samples/AzureContainerApps`
  shape is the reference. On Kubernetes, a `ClusterIP`
  service behind an ingress that terminates TLS is the generic shape.
- **Egress**: restrict outbound traffic to the destinations the config names — the
  vendors' hosts and the token endpoints. A proxy that can reach anywhere can be made
  to talk anywhere; the destination allow-lists in `CredProx:Destinations` are
  fail-closed at the route level, and the network rule is the second layer that makes
  a config mistake harmless.
- **Caller keys on every route.** An internal network is still a network: every route
  that should not be anonymous carries caller authentication (API keys or tokens), so
  a compromised neighbour inside the network is not an admitted caller.

## Outbound restriction

The host needs outbound access to exactly:

- each vendor's API host (the `Destinations` templates),
- each token endpoint (`OAuthClientCredentials`, `LoginExchange`, `TokenExchange`),
- the secret source (Key Vault, or whatever `IConfiguration` provider holds the
  `secret:` values),
- the identity endpoint, when the host uses a platform identity.

Everything else should be refused at the egress rule. This also bounds the blast
radius of a credential: a token minted for one vendor cannot be replayed to a host
the network never lets the proxy reach.

## TLS and forwarded headers

- Every leg that leaves the host is HTTPS. The offline samples use http on loopback
  only because the stand-in is on the same machine; production does not.
- When an edge in front of the proxy terminates TLS, the proxy sees plain HTTP and
  must learn the client's real scheme and host from the forwarded headers. Enable
  `UseForwardedHeaders` on the host and configure it to trust **only** the edge that
  sets them (its address range, the `X-Forwarded-*` names it uses). An untrusted
  forwarded header is a forged one: a caller that can set `X-Forwarded-For` freely can
  spoof the source the audit log and any rate limit see.
- CredProx itself never rewrites or inspects these headers; they are the host's
  concern, and the audit records the path and caller, not the scheme.

## Host identity

Prefer a platform identity over a stored secret:

- **Azure** (Container Apps, VMs, App Service): a user-assigned managed identity for
  Key Vault access, granted the **Key Vault Secrets User** role on the vault (the
  least-privileged built-in role that can read secret values), and, where the vendor is Entra-protected, for the vendor token
  itself (`TokenCredential` credential type — nothing stored, nothing to rotate).
- **Outside Azure**: workload identity federation — the platform's own signed token
  (GitHub Actions OIDC, an AKS projected service-account token) exchanged through a
  federated credential. `samples/WorkloadIdentityFederation` is the reference.
- When a stored secret is unavoidable, it lives in the secret source, never in the
  image, the committed config or the environment file that travels with the deploy.

## Protecting the health and metrics endpoints

- The `credprox` health check (registered by `AddOperations()` when a `CredProx:Health`
  section is present) reports credential health: an expiring certificate turns it
  `Degraded`, a credential that cannot produce a token turns it `Unhealthy`.
- **Do not point liveness at it.** A vendor or identity-provider outage makes the check
  `Unhealthy`, and a restart cannot fix someone else's outage: the platform would kill
  healthy pods for nothing, over and over. Liveness answers only "is the process
  alive", from an endpoint that runs no checks. Use the `credprox` check for readiness
  and for alerting.
- `MapHealthChecks` answers 200 for `Healthy` **and** `Degraded` by default, and 503 for
  `Unhealthy`. That suits readiness (a certificate that expires in 30 days should raise
  an alert, not drain traffic), but alert on `Degraded` from the check's status or the
  `credprox.health.status` metric, not from the HTTP code. To make the mapping explicit:

  ```csharp
  using Microsoft.AspNetCore.Diagnostics.HealthChecks;
  using Microsoft.Extensions.Diagnostics.HealthChecks;

  // liveness: no checks run, 200 while the process serves requests
  app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });

  // readiness: the credential check
  app.MapHealthChecks("/health/ready", new HealthCheckOptions
  {
      Predicate = check => check.Name == "credprox",
      ResultStatusCodes =
      {
          [HealthStatus.Healthy] = StatusCodes.Status200OK,
          [HealthStatus.Degraded] = StatusCodes.Status200OK,   // alert, keep serving
          [HealthStatus.Unhealthy] = StatusCodes.Status503ServiceUnavailable,
      },
  });
  ```

  Readiness covers every credential on the instance: one vendor's credential failing
  takes the pod out of rotation for all routes. If that is wrong for your mix of
  vendors, keep readiness plain as well and rely on alerting.
- The metrics endpoint carries the rejection and usage counters. Keep it off the
  public surface: internal ingress only, or authenticated, or scraped by the platform
  from inside the network. A public metrics endpoint leaks caller volume and
  rejection rates to anyone who asks.

## Secret rotation

- The secret source reloads on an interval you set: `AddAzureKeyVault` with
  `ReloadInterval` (30 s in the ACA sample; the stock provider default never polls, so
  without it rotation waits for a restart). Key-per-file mounts reload only when the
  provider watches the directory: `AddKeyPerFile(path, optional, reloadOnChange: true)`.
  Without `reloadOnChange: true` a rotated file is not seen until a restart. The
  `samples/MutualTls` host sets it; `samples/DataFactory` does not, so copy the former.
- Rehearse rotation before you need it, in a non-production environment: overwrite the
  secret value in the source, wait one reload interval, then send a request through a
  route that uses it and confirm the vendor accepts the new value (and, for a revoked
  old value, that nothing still presents it). Watch `credprox.token.fetches` and the
  host log while you do it.
- Caller keys rotate by adding a second key entry and retiring the old one — the
  registry stores unsalted SHA-256 hashes, so a leaked config is only as safe as the
  keys' entropy (128 bits or more).

## Logging and audit retention

- Turn audit on with a `CredProx:Audit` section. Each request produces one record in
  the log category `CredProx.Audit`, with the caller, the credential name (never its
  value), status, latency and bytes. A slow sink cannot stall requests. Details:
  [Production checklist, §4](production.md#4-health-metrics-and-audit).
- Set retention on whatever collects the log: the audit trail is the record of who
  called what through the proxy, and it outlives the request. Keep it long enough to
  answer "who called this vendor last Tuesday", short enough to satisfy your data
  policy.
- Audit masks a built-in set of sensitive headers and fields. If your vendors or
  callers use other sensitive names, add them with `RedactHeaders` and
  `RedactJsonFields`.

## Rate limits and the kill switch

- Set `CredProx:Throttling` limits for every cluster, and caller budgets for every
  caller. A vendor `429` with `Retry-After` pauses the cluster (or, for partitioned
  traffic, the credential and partition) for that long, up to `MaxPause`. Limits apply per instance: see [Running several
  instances](production.md#8-running-several-instances).
- Make sure operators can edit `CredProx:KillSwitch` during an incident without a
  deploy. It reloads live and refuses a caller or a cluster before any vendor call. How
  it behaves: [The kill switch](production.md#5-the-kill-switch).
- `CredProx:Throttling` is read at startup; changing it needs a restart. The kill switch
  reloads live.

## State that callers share

Some protections are shared by every caller of a cluster, or of the whole instance. A
caller that can trigger them affects the others. Each one is deliberate, and each has
settings that limit how far one caller reaches.

**The circuit breaker is per cluster.** It counts transport errors, attempt timeouts and
`408`, `500`, `502`, `503` and `504` responses from every caller, and each retry counts as
one more attempt. With the defaults, 8 attempts in 30 seconds with half of them failing
open it for 30 seconds. Every caller of that cluster then gets
`503 credprox.upstream_unavailable`. A caller whose requests make the vendor fail or stall,
such as a query that runs past `AttemptTimeout`, can open it for everyone. This is
intended: at the proxy, failures caused by one caller's input look the same as a vendor
outage, and a breaker per caller would let every caller keep sending to a vendor that is
down. To limit one caller's reach:

- Give each caller a budget on the cluster (`Callers:<id>:Limits`, or its `Clusters:<id>`
  override). The breaker opens on the failure ratio across all traffic, so a caller whose
  budget is small next to the cluster's normal traffic cannot reach `FailureRatio` alone.
- On a cluster shared with callers you trust less, raise `MinimumThroughput` and
  `FailureRatio` under `CredProx:Resilience:Clusters:<id>`, or lower `MaxRetries` so one
  request counts fewer times.
- Route a high-risk caller to its own YARP cluster with the same vendor address. Breakers,
  throttles and vendor pauses are per cluster, so its failures open only its circuit.
- Alert on `credprox.resilience.circuit_opened`, and take the caller out of service with
  the kill switch during an incident.

**A vendor `429` pauses its scope.** With `PauseOnVendorThrottle`, a request with an
admitted partition pauses only its route's credential and that partition. Unpartitioned
traffic shares one vendor quota, so a `429` there pauses all of the cluster's
unpartitioned traffic, whichever caller drew it. `MaxPause` caps how long that lasts. A
separate cluster per caller also separates the pause.

**`CredProx:MaxAggregateBodyBytes` is per instance.** It bounds the request bodies
CredProx reads into memory at once, such as those an HMAC credential with `BufferBody`
signs. It is first come, first served, and each body counts until its response has been
sent, so a caller that reads responses slowly keeps its bodies counted. One caller holding
enough of them can make other callers' buffered requests fail with `413`. There is no
separate per-caller share: on each cluster, a caller's share is already its
`Limits:MaxHeldInbound` times the credential's `MaxBodyBytes`. To keep one caller well below the instance bound:

- Give every caller a budget, so `MaxHeldInbound` applies, and set `MaxHeldInbound` so
  that it times `MaxBodyBytes` is a small part of `MaxAggregateBodyBytes`. The default
  held bound (256) times the 1 MiB `MaxBodyBytes` default equals the 256 MiB default
  aggregate.
- Keep Kestrel's `MinResponseDataRate`, and set `MaxConcurrentConnections`, so slow
  readers are cut off and the width of one client is capped.

## Container hardening

The ACA sample is the reference shape:

- no secrets in the image or in committed config; one environment-injected
  `KeyVault__Uri`; managed identity for vault access;
- internal-only ingress; caller keys on every route;
- a plain `/health` endpoint (no checks registered) for the platform's liveness and
  readiness probes.

On top of that, for any container host:

- run as a non-root user;
- read-only filesystem where the platform allows it (the proxy writes nothing to
  disk);
- if you mount secret files instead of using a vault, mount them read-only and load
  them with `AddKeyPerFile` (an absolute directory, one file per key, as in
  `samples/ADP` and `samples/MutualTls`); rotate by replacing the file;
- drop the shell and the package manager from the runtime image — a compromised
  process should not be able to install anything;
- cap the resources so one runaway route cannot starve the host.

## Patching and the daily dependency watch

- Watch dependencies daily: the proxy sits between callers and vendors, so a
  vulnerability in its HTTP stack, its identity stack or its configuration binding is
  a vulnerability in the door. `dotnet list package --vulnerable --include-transitive`
  and the platform's dependency alerts are the minimum; a daily scheduled check is the
  practice.
- Patch and redeploy on the same day a fix lands for anything the host actually uses.
- The certificate-expiry probe (`CredProx:Health:CertWarningDays`, default 30) is the
  daily watch for the one credential the platform cannot patch for you: a client
  certificate that is about to expire turns the health check `Degraded` before it
  expires.

## Monitoring the rejection metrics

The proxy tells you, in metrics, when it is refusing work:

- `credprox.throttle.rejected` and `credprox.caller_throttle.rejections` — traffic
  shed by the rate limits;
- `credprox.killswitch.rejections` — traffic killed by the switch, tagged with the
  kind (`caller` or `cluster`) and the id;
- `credprox.resilience.circuit_opened` — a vendor that has tripped the breaker;
- `credprox.token.fetches` (success|failure) and `credprox.token.fetch.duration` — the
  credential pipeline's own health;
- `credprox.health.status` — the probe loop's verdict.

Alert on a rising rejection rate and on any circuit opening: both mean the proxy is
doing its job against something that is misbehaving — a caller over its limit, a vendor
that is down, a credential that stopped working.

## Azure Container Apps

The shipped shape (`samples/AzureContainerApps`):

- one image, four roles, internal ingress, managed identity reaching Key Vault
  (stock provider, explicit `ReloadInterval`), nothing secret on disk;
- caller keys at the ingress, a plain `/health` endpoint for the probes.

The sample's README deploys with `az containerapp create` flags. The same shape as a
Container Apps YAML file, for `az containerapp create --yaml containerapp.yaml`:

```yaml
# containerapp.yaml: the secure shape, condensed
name: credprox
type: Microsoft.App/containerApps
location: <region>
identity:
  type: UserAssigned
  userAssignedIdentities:
    <identity-resource-id>: {}
properties:
  managedEnvironmentId: <environment-resource-id>
  configuration:
    ingress:
      external: false        # internal only; the edge you put in front sets forwarded headers
      targetPort: 8080
  template:
    containers:
      - name: credprox
        image: <registry>/credprox:<tag>
        args: ["--urls", "http://+:8080"]
        env:
          - name: KeyVault__Uri          # a plain setting, not a secret: secrets stay in the vault
            value: https://<vault>.vault.azure.net/
          - name: AZURE_CLIENT_ID        # names the user-assigned identity
            value: <identity-client-id>
        probes:
          - type: Liveness
            httpGet: { path: /health, port: 8080 }
          - type: Readiness
            httpGet: { path: /health, port: 8080 }
    scale:
      minReplicas: 1
      maxReplicas: 3
```

In the sample `/health` runs no checks. If you add the `credprox` check, keep liveness on
an endpoint without it (see [the health section](#protecting-the-health-and-metrics-endpoints)).

## AKS

- `ClusterIP` service behind an ingress that terminates TLS and sets the forwarded
  headers the host trusts.
- The pod's identity is a projected service-account token exchanged through a
  federated credential (`WIF__PLATFORM=aks`), or a user-assigned identity for the
  vault.
- The liveness probe points at a plain endpoint that runs no checks; the readiness
  probe may use the `credprox` check (see
  [the health section](#protecting-the-health-and-metrics-endpoints)), so a failing
  credential takes the pod out of rotation instead of restarting it.
- Network policy: egress allowed only to DNS, the vendor hosts, token endpoints and the
  vault; ingress only from the ingress controller. A Kubernetes `NetworkPolicy` cannot
  select hosts by name, only by IP range (`ipBlock`), pod and namespace. Use the
  vendors' published CIDRs where they exist; for a host-name allow-list use an egress
  gateway, an FQDN-capable CNI policy (for example Cilium or Calico) or a firewall in
  front of the cluster.

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: credprox-egress
spec:
  podSelector:
    matchLabels: { app: credprox }
  policyTypes: [Egress]
  egress:
    - to:                                       # DNS: without it no host name resolves
        - namespaceSelector:
            matchLabels: { kubernetes.io/metadata.name: kube-system }
          podSelector:
            matchLabels: { k8s-app: kube-dns }
      ports:
        - { protocol: UDP, port: 53 }
        - { protocol: TCP, port: 53 }
    - to:
        - ipBlock: { cidr: 203.0.113.0/24 }     # replace with the vendor, IdP and vault ranges
      ports:
        - { protocol: TCP, port: 443 }
```

## Generic Kubernetes

The same three layers, whatever the distribution:

- **ingress** terminates TLS and sets the forwarded headers; the service is
  `ClusterIP`;
- **network policy** restricts egress to DNS, the vendors, token endpoints and the
  secret source (by CIDR, or through an egress gateway, an FQDN-capable CNI policy or a
  firewall when you need host names), and ingress to the ingress controller;
- **the pod** runs as non-root with a read-only root filesystem, the secret source
  mounted read-only (key-per-file or the vault provider), a liveness probe on a plain
  endpoint and a readiness probe that may use the `credprox` check.

This pod spec passes the Kubernetes `restricted` Pod Security Standard. `runAsNonRoot`
and `seccompProfile` can be set for the whole pod; `readOnlyRootFilesystem`,
`allowPrivilegeEscalation` and `capabilities` belong to each container. With a read-only
root, .NET needs a writable `/tmp` (its diagnostics IPC socket lives there): mount an
`emptyDir` as below, or set `DOTNET_EnableDiagnostics=0` if you do not need
`dotnet-counters`, `dotnet-trace` or dumps.

```yaml
spec:
  securityContext:                 # pod level
    runAsNonRoot: true
    seccompProfile: { type: RuntimeDefault }
  containers:
    - name: credprox
      image: <registry>/credprox:<tag>
      securityContext:             # container level
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities: { drop: [ALL] }
      volumeMounts:
        - { name: tmp, mountPath: /tmp }
  volumes:
    - { name: tmp, emptyDir: {} }
```

## Method overrides

On a credentialed route the operation allow-list judges the request line, so a
`_method` parameter in the query string or in an `application/x-www-form-urlencoded`
body is refused with `credprox.method_override` rather than travelling to the
vendor: the names are decoded the way the framework's query parser decodes them, so
`%5Fmethod` and `_%6Dethod` are caught, and a form body is inspected under the
aggregate body reservation with a small cap. Detection splits the query and the body
on both `&` and `;`, so `x=1;_method=DELETE` is refused too — Rack-based stacks have
historically split on `;` — while forwarding sends the query through unchanged. The
residual: a `multipart/form-data`
body is not parsed, so if a vendor framework honours `_method` in multipart bodies,
give callers with operation allow-lists a separate route that carries no multipart
body, or refuse multipart on those routes.

## See also

- [Production checklist](production.md): startup validation, secrets, scrubbing, the
  kill switch, reload and running several instances.
- [Credential rotation](operations/credential-rotation.md): the rotation steps this
  page's rotation section relies on.
- [Metrics](operations/metrics.md): every instrument and tag, including the rejection
  metrics above.
- [Security policy](../SECURITY.md): what counts as a vulnerability and how to report
  one.
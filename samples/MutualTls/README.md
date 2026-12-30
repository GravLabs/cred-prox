# MutualTls: a client certificate per cluster

## What it shows

`CredProx.Connection` on a YARP cluster attaches a **client certificate** to every TLS
connection that cluster makes — the certificate is a connection property, not a request
header, so it never touches the caller or the route logic. Two variants:

- **local nginx** (offline, runs in CI): nginx is configured with `ssl_verify_client on`
  and echoes the subject of the certificate it received — the upstream itself proves which
  certificate CredProx presented.
- **public `client.badssl.com`**: a real internet endpoint that refuses connections without
  a client certificate, using BadSSL's published test certificate. No Docker, no accounts.

Plus a **certificate-rotation walkthrough** that swaps the live certificate with no restart.

## When to use it

- Your vendor requires **mutual TLS**: it refuses connections that do not present a client
  certificate, and you want the certificate attached per cluster in config.
- You need the certificate to survive **rotation without a restart** — the key-per-file
  secret provider reloads it and the next connection presents the new one.
- You want the certificate to stay a connection property: callers never see or hold it,
  and route logic never touches it.

## Run it

You need Docker and `openssl` for the local variant; the BadSSL variant needs nothing
(internet for the one download).

### Local variant

```bash
cd samples/MutualTls
./generate-certs.sh                      # sample CA, nginx cert, client cert CN=client-alpha
docker compose up -d                     # nginx requiring a client cert, on :8444
SSL_CERT_FILE=$PWD/certs/ca.crt dotnet run
```

`SSL_CERT_FILE` makes .NET trust the sample CA for the upstream connection — one env var,
no code. (In production you use a real CA and need nothing.)

Now the request **without** a credential — plain HTTP to the proxy:

```bash
curl -s http://localhost:5083/
```

```
CN=client-alpha
```

### BadSSL variant

BadSSL publishes its test client certificate for exactly this purpose. Download it into the
key-per-file secret directory (not committed — `secrets.d/` is gitignored):

```bash
mkdir -p secrets.d
curl -s https://badssl.com/certs/badssl.com-client.pem -o secrets.d/CredProx__Secrets__client-cert
ASPNETCORE_ENVIRONMENT=Badssl dotnet run
```

The published file is one PEM whose private key is encrypted with the password
`badssl.com`, so `appsettings.Badssl.json` sets `ClientCertificatePassword` on the
connection; the generated-certificate variant needs no password.

```bash
curl -s http://localhost:5083/ | head -3
```

### Certificate rotation, live

With the proxy and nginx still running:

```bash
./generate-certs.sh client-beta     # rewrites secrets.d/CredProx__Secrets__client-cert
curl -s http://localhost:5083/      # → CN=client-beta
```

No restart. The key-per-file provider watches the directory and reloads configuration; the
connection registry sees the new secret value, rebuilds the certificate, and the next
connection to that cluster presents the new client certificate. nginx (still trusting the
same CA) echoes the new subject.

## Expected output

nginx verified the client certificate CredProx presented and echoed its subject — callers
over plain HTTP never see or hold the certificate. `client.badssl.com` confirms the
certificate in its page. The only difference between the variants is one config file
(`appsettings.Badssl.json` changes the cluster address); the connection, the secret
reference and the route are identical.

## Configuration

```jsonc
"CredProx": {
  "Connections": {
    "mtls": {
      "ClientCertificate": "secret:client-cert"   // PEM bundle (cert + key) behind a secret ref
      // "ClientCertificatePassword": "secret:…"  // for an encrypted PKCS#8 key
    }
  }
},
"ReverseProxy": {
  "Routes": {
    "upstream": { "ClusterId": "upstream", "Match": { "Path": "/{**catch-all}" } }
  },
  "Clusters": {
    "upstream": {
      "Destinations": { "upstream": { "Address": "https://localhost:8444/" } },
      "Metadata": { "CredProx.Connection": "mtls" }   // this cluster presents the certificate
    }
  }
}
```

The certificate itself is the file `secrets.d/CredProx__Secrets__client-cert`, loaded by
`AddKeyPerFile` — a directory of files is a normal `IConfiguration` provider, so
`secret:client-cert` resolves from it like any other source.

## Production notes

- Use a real CA in production; the sample CA and `SSL_CERT_FILE` exist only so the offline
  run can trust nginx.
- Rotate by rewriting the key-per-file secret: the provider watches the directory, the
  connection registry rebuilds the certificate, and the next connection presents the new
  one — no restart.
- An encrypted PKCS#8 key needs `ClientCertificatePassword`, also behind a `secret:` ref.
- The certificate is a connection property: it never appears in caller-visible bytes or
  route logic.

## What just happened

Tracing `curl http://localhost:5083/`:

1. YARP matches the `upstream` route; the request has no credential and the route names none.
2. The cluster carries `CredProx.Connection=mtls`. When CredProx builds the HTTP client for
   that cluster, it resolves `secret:client-cert`, loads the PEM bundle, and puts the
   certificate into the handler's client credentials.
3. The TLS handshake to nginx presents that certificate; nginx verifies it against the
   sample CA and accepts the connection.
4. nginx returns `$ssl_client_s_dn` — `CN=client-alpha` — so the response body is the
   upstream's own record of which certificate CredProx used.

## Verify it

One test, driving the real host over real sockets from `tests/CredProx.SampleSmokes`:
it generates the PKI, starts nginx from `docker-compose.yml`, and checks that nginx
echoes the subject of the client certificate the proxy presented.

```bash
dotnet test tests/CredProx.SampleSmokes --filter Sample=MutualTls
# or the one-line wrapper (what CI runs):
cd samples/MutualTls && ./smoke.sh
```
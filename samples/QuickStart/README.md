# QuickStart: a static key, attached by the proxy

## What it shows

The smallest useful CredProx host: one route, one destination, one credential. The caller
sends **no credential at all**; CredProx attaches a static API key to the forwarded request
because the route's metadata names the credential. This is the "the key lives in one place,
the proxy, not in every client" pattern. It also shows response scrubbing redacting the
attached key before the caller sees the body.

## When to use it

When you are new to CredProx and want the shortest path from nothing to a working proxy:
one route, one credential, no vendor account, no Docker. Start here, then move to the
sample that matches your vendor.

## Run it

Nothing but the .NET SDK is needed. The example proxies to the public `postman-echo.com`
echo service, which shows back the headers it received. No accounts, no Docker.

```bash
dotnet run --project samples/QuickStart
```

Then, in another terminal — note there is **no credential in this request**:

```bash
curl -s http://localhost:5080/echo/headers
```

To verify without internet, the offline stand-in for `postman-echo.com` is the WireMock
container in `docker-compose.yml`. Running the host with `ASPNETCORE_ENVIRONMENT=Development`
merges `appsettings.Development.json` over the base config, which repoints the destination
at the stub:

```bash
cd samples/QuickStart
docker compose up -d
ASPNETCORE_ENVIRONMENT=Development dotnet run
```

The offline check itself is one test per behavior, driving the real host over real sockets
from `tests/CredProx.SampleSmokes`:

```bash
dotnet test tests/CredProx.SampleSmokes --filter Sample=QuickStart
# or the one-line wrapper:
cd samples/QuickStart && ./smoke.sh
```

## Expected output

The response is postman-echo's JSON. The key reaches the upstream, and response
scrubbing — on by default — redacts its value before the caller sees the body:

```json
{ "headers": { "X-API-Key": "[redacted]", ... } }
```

The `X-API-Key` header was added by CredProx. The caller never had it — and never
sees it. The offline check proves both halves: the stub's journal shows the plain key
arrived, the caller's echo shows it redacted.

## Configuration

Everything is in `appsettings.json` — no vendor-specific C#:

```jsonc
"CredProx": {
  "Destinations": {
    "echo": { "Template": "https://postman-echo.com" }
  },
  "Credentials": {
    "echo-key": {
      "Type": "StaticKey",
      "Name": "X-API-Key",
      "Secret": "secret:echo-key"      // a secret: reference, never a literal in route config
    }
  },
  "Secrets": {
    "echo-key": "demo-static-key"      // demo only — see production notes below
  }
},
"ReverseProxy": {
  "Routes": {
    "echo": {
      "ClusterId": "echo",
      "Match": { "Path": "/echo/{**catch-all}" },
      "Transforms": [ { "PathRemovePrefix": "/echo" } ],
      "Metadata": {
        "CredProx.Destination": "echo",     // which destination rule applies
        "CredProx.Credential": "echo-key"   // which credential to attach
      }
    }
  },
  "Clusters": {
    "echo": { "Destinations": { "echo": { "Address": "https://postman-echo.com/" } } }
  }
}
```

`Program.cs` is the standard CredProx host block — `AddCredProx` for the core defaults,
plus the proxy loaded from the `ReverseProxy` section — identical in every example.

## Production notes

`CredProx:Secrets` in `appsettings.json` is fine for a demo. In production put the same
keys in environment variables (`CredProx__Secrets__echo-key`), user-secrets in
development, or a key-per-file directory (`AddKeyPerFile`) — the `secret:` reference
resolves through the ordinary `IConfiguration`, so any configuration provider works. One
catch with hyphenated names: bash `export` rejects them ("not a valid identifier"), so
deliver them as `env 'CredProx__Secrets__echo-key=<value>' dotnet run` — .NET reads such
variables fine.

## What just happened

Tracing `curl http://localhost:5080/echo/headers`:

1. YARP matches the `echo` route (`/echo/{**catch-all}`) and strips the `/echo` prefix.
2. The route metadata says `CredProx.Credential=echo-key`, so CredProx resolves that
   credential binding.
3. The binding is a `StaticKey` whose `Secret` is the reference `secret:echo-key`; the
   configuration secret source resolves it to the configured value.
4. CredProx attaches `X-API-Key: demo-static-key` to the forwarded request and applies the
   destination template, so it goes to `https://postman-echo.com/headers`.
5. The caller's request carried no credential; the upstream received one. That difference is
   the entire product.
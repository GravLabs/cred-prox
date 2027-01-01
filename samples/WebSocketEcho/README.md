# WebSocketEcho

## What it shows

A WebSocket handshake and the socket behind it passing through CredProx: caller
authentication, the operation allow-list and the credential attach all run on the
upgrade request, and the stand-in vendor sees the credential on it. The frames on
the open socket are the tunnel's own business — the production guide states what
each feature does and does not see there. Scrubbing is off in this sample on
purpose: with it on, the proxy refuses the upgrade instead of silently leaving
the frames unredacted.

## When to use it

When you proxy a WebSocket service through CredProx and want the credential and
the caller governance on the handshake, and you have turned scrubbing off for
that host (or accept the refusal while it is on).

## Run it

```bash
./smoke.sh
```

The tests drive a stand-in: a local WebSocket echo endpoint records the
Authorization header of the upgrade request, and the sample host proxies `/ws`
to it with a static-key credential.

## Expected output

`Passed!` with `Failed: 0`: the upgrade carries the credential, the frames echo
byte-exact both ways, and with scrubbing on the proxy answers the upgrade with
`403` and `credprox.upgrade_refused`.

## Configuration

`CredProx:Credentials:wif` is a static key attached as `Authorization: Bearer …`;
the route `/ws` carries `CredProx.Credential: wif`; the cluster points at the
stand-in. `CredProx:Scrubbing:Enabled` is false here — the refusal cell turns it
back on for one host instance.

## Production notes

Upgrades pass through with the request-side governance applied; on the open
socket the scrubber, metering, throttling and resilience cannot see frames. See
the connection-upgrade section of the production guide and the refusal ADR.
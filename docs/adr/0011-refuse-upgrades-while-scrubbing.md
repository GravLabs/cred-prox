# ADR-0011: Refuse connection upgrades while response scrubbing is enabled
Date: 2026-12-31. Status: accepted (lead brief, 2026-12-31).
Milestone: M67.
## Context
A WebSocket handshake, and any other connection upgrade, passes through the
proxy's request features like any other request: caller authentication, the
operation allow-list, the credential attach and the header hygiene all run on it,
and the vendor sees the credential on the upgrade. Once the `101` lands, however,
the socket is a tunnel: the response scrubber, which redacts injected secrets
from text-like bodies, can no longer see the frames, and neither can metering or
the error normaliser. A caller who turned scrubbing on expects redaction on
everything the proxy touches; forwarding the upgrade anyway would silently break
that expectation for the whole life of the socket.
## Decision
While `CredProx:Scrubbing:Enabled`, the transform refuses an upgrade request —
recognised through the framework's own signals: the HTTP/1.1 upgrade feature,
the HTTP/2 and HTTP/3 extended-connect feature, or any CONNECT — with `403`
and the problem code `credprox.upgrade_refused`,
after caller authentication and the allow-list have run, so an unauthenticated
caller still gets its own problem. Hosts that must carry WebSockets turn
scrubbing off for that host; the refusal is per host, never per route.
## Consequences
- The refusal is loud and testable: the WebSocketEcho sample's smoke cells prove
  the upgrade carries the credential and echoes frames with scrubbing off, and
  that scrubbing on answers `403` with the code.
- Hosts carrying long sockets must also know the other tunnel facts, which the
  production guide states: metering records nothing on an open socket,
  throttling holds one permit for the socket's life, and the resilience
  per-attempt timeout cuts an idle socket.
- Upgrades are never retried and never buffered: a refused upgrade costs one
  request, not a tunnel.
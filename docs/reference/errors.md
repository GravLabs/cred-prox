# Error catalogue

Every problem CredProx answers with carries an RFC 7807 `application/problem+json`
body whose `code` member is one of the stable `credprox.*` codes below. The code is
the machine-readable identity; the title is a static, caller-safe sentence. Request
values, secret references and exception messages never enter the body.

Codes whose origin is the vendor carry the vendor's own status; every other code is
raised by the proxy itself and its status is fixed.

| Code | Status | Meaning | Typical cause | Fix |
| ---- | ------ | ------- | ------------- | --- |
| `credprox.caller_unauthenticated` | 401 | A valid caller API key is required. | The request carried no caller key, or the key is unknown, revoked or malformed. | Send the caller key the route expects, in the configured header or query parameter. |
| `credprox.caller_disabled` | 503 | The caller is temporarily out of service. | The caller's id is listed under `CredProx:KillSwitch:Callers`. The caller authenticated first; the switch takes it out of service. | Remove the caller's id from `CredProx:KillSwitch:Callers`; the change takes effect on configuration reload. |
| `credprox.vendor_disabled` | 503 | The destination is temporarily out of service. | The destination's YARP cluster id is listed under `CredProx:KillSwitch:Clusters`. | Remove the cluster id from `CredProx:KillSwitch:Clusters`; the change takes effect on configuration reload. |
| `credprox.caller_throttled` | 429 | The caller exceeded its request budget for this destination. Try again later. | The caller's per-destination rate limit or concurrency limit is exhausted. | Retry after the window; raise the caller's limit if the budget was too small. |
| `credprox.throttled` | 429 | The outbound call to this destination is throttled. Try again later. | The destination's outbound throttle queue is full or the wait exceeded its bound. | Retry after the `Retry-After` window; raise the throttle queue or wait bound if this is routine. |
| `credprox.consent_required` | 401 | The user has not yet authorized this application. | The credential needs a user consent and the inbound token shows none. | Complete the consent flow and retry with the resulting token. |
| `credprox.inbound_token_missing` | 401 | This route requires an inbound bearer token. | The route is configured to require an inbound token and the request carried none. | Send the user's bearer token on the request. |
| `credprox.inbound_token_invalid` | 401 | The inbound token was rejected. | The inbound token is expired, malformed or fails its signature or audience check. | Obtain a fresh token and retry. |
| `credprox.method_override` | 403 | The request carries a `_method` override. | On a credentialed route the operation allow-list judges the request line, so a `_method` parameter in the query or in an inspectable form body is refused instead of travelling to the vendor. | Send the operation on the request line; the `_method` override is not honoured on credentialed routes. |
| `credprox.operation_not_allowed` | 403 | The caller is not allowed this operation. | The operation is not in the caller's operation allow-list, or the partition source rejected it as forbidden. | Add the operation to the caller's allow-list, or send an allowed partition value. |
| `credprox.model_not_allowed` | 403 | The caller is not allowed this model. | The model the request names is not on the caller's `CredProxAI:Models` list, the caller has no list while `UnlistedCallers` refuses, or the body could not be read with certainty (oversized, unparseable, non-JSON, compressed, duplicated `model` key, no model). | Add the model to the caller's list, or send a body the allow-list can read. |
| `credprox.partition_not_allowed` | 400 | The requested partition is not allowed. | The partition value is missing or not among the values the partition source allows. | Send a partition value the source accepts. |
| `credprox.canonical_ambiguous` | 422 | A signed request component carries the configured HMAC separator; the signature would be ambiguous. | A method, header, path or query value used in the canonical string contains the separator character. | Change the separator or the offending value so the canonical string is unambiguous. |
| `credprox.body_too_large_to_sign` | 413 | The request body is too large to sign. | The request body exceeds the configured maximum body size for HMAC signing. | Reduce the body, or raise the signing body limit if the larger body is intended. |
| `credprox.credential_unavailable` | 502 | The outbound credential could not be obtained. | The credential provider failed: the secret is missing, the vendor refused, or the token fetch errored. | Check the credential's secret reference and the vendor's availability; the credential's own logs name the failure. |
| `credprox.key_pool_cooled` | 429 | Every key in the pool is cooling down. | A `KeyPool` credential's keys were all cooled by vendor `429` answers; the request was answered without a vendor call, with the shortest remaining `Retry-After`. | Wait out the `Retry-After`, or widen the pool / raise the vendor's rate for this credential. |
| `credprox.upstream_unavailable` | 503 | The circuit breaker for this upstream is open. Try again later. | The upstream failed enough within the sampling window to open the circuit. | Wait for the break duration to elapse and the circuit to half-open; fix the upstream if it keeps failing. |
| `credprox.upstream_timeout` | 504 | The upstream did not respond within the attempt timeout. | The upstream exceeded the configured attempt timeout. | Retry; raise the attempt timeout if the upstream is legitimately slower. |
| `credprox.response_uninspectable` | vendor status (502 when the vendor answered under 400) | The upstream response was withheld. | The response could not be scrubbed or inspected (for example an unbuffered or oversized body where inspection is required). | Retry; if it persists, the response shape needs a scrubbing rule or a larger inspection buffer. |
| `credprox.vendor_error` | the vendor's own status | The vendor answered with an error and the error normaliser rewrote it. | The upstream returned a 4xx or 5xx; the vendor's error class stays visible, its payload is preserved in `vendor_detail`. | Read `vendor_detail` and the vendor's own status; fix the upstream condition. |
| `credprox.upgrade_refused` | 403 | The connection upgrade was refused. | The request asked for a connection upgrade (WebSocket, or HTTP/2 extended CONNECT) while response scrubbing is enabled; the proxy cannot redact the frames of an open socket. | Turn scrubbing off for this host, or use a plain HTTP route; see the upgrade section of the production guide. |
| `credprox.internal_error` | 500 | The proxy failed to process the request. | An unexpected internal failure in the proxy pipeline. | Retry; if it persists, the proxy log names the failing stage. |

## Reading a problem document

A problem body looks like this:

```json
{
  "type": "urn:credprox:errors:proxy",
  "status": 429,
  "title": "The caller exceeded its request budget for this destination. Try again later.",
  "code": "credprox.caller_throttled"
}
```

- `type` is `urn:credprox:errors:proxy` for every problem the proxy itself produced,
  and a vendor URN for a normalised vendor error. It is a URN, not a URL: no host
  needs to be reachable to identify it.
- `code` is the stable identity from the table above. Branch on it, not on the title.
- `title` is a static sentence; never parse it.
- A throttling refusal also carries a `Retry-After` header in seconds.
- `credprox.vendor_error` additionally carries `vendor_detail` with the vendor's own
  error payload, preserved as it arrived.

Plugin-supplied codes: a credential provider's `CredentialRefusalException` may carry its
own `credprox.*` code. The code must match the shipped shape — the `credprox.` prefix
followed by lowercase letters, digits and underscores — or the response falls back to
`credprox.credential_unavailable`; a status outside 4xx/5xx does the same.

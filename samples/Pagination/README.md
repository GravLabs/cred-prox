# Pagination: an example extension that merges a vendor's pages

This is an **example extension**, not a CredProx feature. CredProx forwards one request to
one upstream call; this sample shows how to change that with your own code through the
`CredProx.Abstractions` feature contracts. Those contracts (`IPipelineFeature`,
`IRequestFeature`, `IResponseFeature`) are marked `[Experimental]` and may still change
before 1.0. Copy the code and own it.

## What it shows

- **`PaginationFeature` / `PaginationHandler`** (an `IPipelineFeature`): for a GET on a route
  that opts in, it follows RFC 8288 `Link: <...>; rel="next"` headers and returns one
  response, `{"items":[...]}`, with every page's items in order.
- **The credential reaches every page.** CredProx attaches the credential in a request
  transform, before the pipeline handlers run, so the request this handler receives
  already carries it. Each follow-up is a clone of the request that fetched the previous
  page (`ProxyRequestCloner.Clone`): its headers, credential included, and its message
  options, which carry the per-request state the inner handlers need. A 401 on any page
  is refreshed by refresh-on-401 as usual, and the next page is cloned from that retry,
  so it carries the fresh token.
- **Fail closed.** A next link that leaves the original scheme, host and port (or cannot
  be parsed, or carries user info) is refused with a 502 problem response and never
  requested. A walk past `MaxPages` or `MaxBytes` is also a 502 problem response, never a
  partial result. A page that is not a 2xx JSON response is returned unchanged.
- **Where it sits.** Pipeline features wrap the outbound call outside CredProx's response
  dispatcher, so the response features (scrubbing, error normalisation, metering) run on
  **each page** before this handler sees it. The merged response is built only from
  scrubbed pages: page 2 of the stand-in echoes the bearer token, and the caller gets
  `[redacted]`. Metering's byte counter wraps the caller's response, so it records one
  request with the merged size. With `CredProx.Operations` registered, order 20 puts this
  handler outside throttling (10) and resilience (0): each page takes its own throttle
  permit and gets its own retries.
- Two smaller examples the [extending guide](../../docs/extending.md#shaping-requests-and-responses)
  quotes: `ApiVersionHeaderFeature` (an `IRequestFeature` that adds a vendor-required
  header from route metadata) and `RenameFieldFeature` (an `IResponseFeature` that renames
  a JSON field, with a size cap).

`StubApi/` is the offline vendor: a client-credentials token endpoint issuing numbered
tokens, three pages of three items, and a journal of what each data request carried.

## When to use it

When a vendor pages its results with `Link` headers and your callers want one answer, and
the result is small enough to hold in memory. Merging means buffering: an opted-in route
gives up streaming, and the caller waits for the last page before it sees the first byte.
For large or unbounded collections, let the caller page through the proxy instead.

## Run it

```bash
cd samples/Pagination
(cd StubApi && dotnet run &)   # the paged-vendor stand-in on :8113
dotnet run                     # the proxy on :5115
```

Then call through the proxy with no credential of your own:

```bash
curl -s http://localhost:5115/vendor/items     # opted in: all pages merged
curl -s -i http://localhost:5115/raw/items     # same vendor, not opted in: page 1 and its Link header
curl -s http://localhost:5115/vendor/offorigin # next link on another origin: refused
curl -s http://localhost:8113/__journal        # what the vendor received, page by page
```

## Expected output

The merged response, nine items from three pages, with page 2's echo of the token redacted:

```
{"items":[{"id":1,"page":1},{"id":2,"page":1},{"id":3,"page":1},{"id":4,"page":2},{"id":5,"page":2},{"id":6,"page":2,"seen":"Bearer [redacted]"},{"id":7,"page":3},{"id":8,"page":3},{"id":9,"page":3}]}
```

The off-origin link:

```
{"type":"urn:credprox:errors:proxy","title":"The upstream\u0027s next-page link leaves the original origin or cannot be parsed.","status":502,"code":"pagination.next_link_refused"}
```

The journal shows `"authorization":"Bearer pg-token-1"` and `"apiVersion":"2024-10-01"` on
the requests for page 1, `?page=2` and `?page=3`.

## Configuration

| Key | Default | Meaning |
|---|---|---|
| Route or cluster metadata `Pagination.Follow` | absent | `true` opts the route in (on the cluster, every route to it) |
| `Pagination:MaxPages` | `10` | The most pages one request fetches, the first included. One more next link is a 502 with `pagination.max_pages_exceeded`. |
| `Pagination:MaxBytes` | `1048576` | The most body bytes all pages together may carry. Over it is a 502 with `pagination.max_bytes_exceeded`. |
| `Pagination:ItemsProperty` | `items` | The top-level array each page carries and the merged response returns. |

The caps are validated at startup. Only GET requests are followed. On opted-in routes the
handler drops the caller's `Accept-Encoding`, so the pages arrive uncompressed and can be
read. The problem codes are the sample's own: `credprox.*` codes belong to the library.

## Production notes

- **Credentials outside headers are not carried.** The clone copies headers. A credential
  attached to the query string is not on the vendor's next link, so the follow-up goes
  without it. HMAC-signed routes cannot opt in either: the signature covers the first
  request's path and time only.
- **Same origin is the only check on a follow-up.** The destination allow-list ran on
  the caller's request, not on the vendor's next link. If your destination template
  narrows to a path, check the next link's path too.
- **A merge is not a stream.** Size `MaxBytes` for your largest legitimate result, and
  remember every in-flight merge holds its pages in memory.
- **Each page is a vendor call.** Vendor rate limits, throttle permits and retries count
  pages, not caller requests. Metering records the caller request once.
- The `[Experimental]` contracts may change before 1.0; pin the CredProx version you
  tested against.

## Verify it

```bash
cd samples/Pagination && ./smoke.sh
# or directly:
dotnet test tests/CredProx.SampleSmokes --filter Sample=Pagination
```

Eight tests: three pages merge into nine items with the same bearer token and the API
version header on every page, and the reflected token comes back redacted; a token
expired after page 1 is refreshed on page 2's 401 and page 3 carries the fresh one; a
`MaxPages` of 2 and a small `MaxBytes` each give a 502 problem response and no partial
result; an off-origin next link is refused and never requested; a failing page 2 is
returned instead of a merge; a route without the opt-in returns page 1 with its `Link`
header; and the response feature renames `full_name` to `name`.

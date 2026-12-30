# Operations: throttling, vendor back-off, circuit breaker, health

## What it shows

What running CredProx in production looks like: three clusters behind one host, each
exercising one operational behaviour, all configured — no C# beyond the standard
registration lines in `Program.cs`. WireMock plays the vendor with three personalities
(`wiremock/mappings/`). Needs Docker.

- **`/limited` — the rate limit protects the vendor.**
  `CredProx:Throttling:Clusters:limited` = 5 permits/second, queue of 2, 1 s max wait.
  The 30-request burst: a handful pass, two queue briefly, the rest get **429 with
  `Retry-After`** (`credprox.throttled`) from CredProx itself — and WireMock's request
  counter proves the vendor never saw the burst. Limits are per cluster, never global.
- **`/vendor` — a vendor 429 pauses the whole cluster.**
  The stub answers its second request with `429` + `Retry-After: 2`. CredProx pauses the
  cluster for exactly that long (`PauseOnVendorThrottle`, capped by `MaxPause` so a hostile
  header can't wedge a cluster): the next request is held for the advertised interval — the
  script times it — and traffic flows again once the pause expires. Queued work waits; work
  beyond `MaxQueueWait` gets 429.
- **`/flaky` — the circuit breaker stops the bleeding.**
  The stub 500s four times, then recovers. `CredProx:Resilience:Clusters:flaky` = failure
  ratio 0.5 over ≥ 4 requests, 3 s break. The fourth failure opens the circuit (the ratio is
  judged on failure outcomes, so the vendor has to still be failing when the minimum
  throughput is met); requests then answer **503** (`credprox.upstream_unavailable`)
  **without reaching the vendor** — the counter freezes — and after the break the half-open
  probe succeeds and the circuit closes. `MaxRetries: 0` keeps the counting honest; retries
  (idempotent methods only) are the default elsewhere.
- **`/health` — credential health.**
  The health leg of `.AddOperations()` runs the token-obtainable and certificate-expiry probes on a
  background loop (here every 5 s) and feeds the `credprox` ASP.NET Core health check. An
  expiring client certificate turns it `Degraded` before it expires; a credential that
  cannot produce a token turns it `Unhealthy` — and the token probe goes through the cache,
  so a healthy credential costs the vendor nothing.

## When to use it

- You are putting CredProx in front of a vendor that rate-limits, throttles with 429 +
  `Retry-After`, or fails intermittently, and you want the operational behaviour —
  throttling, pause, breaker, health — in config, not code.
- You want to see what each behaviour looks like on the wire (who sheds, who pauses, who
  opens the circuit) before you configure it for your own vendor.
- You want credential health folded into the platform's health checks: an expiring
  certificate or a dead token turns the health endpoint `Degraded`/`Unhealthy` before
  traffic does.

## Run it

```bash
cd samples/Operations
docker compose up -d      # the three-personality WireMock vendor on :8091
dotnet run &              # the host on :5091
./load.sh                 # drives and asserts each behaviour, transcript below
docker compose down
```

`load.sh` is the shortened load script (the nightly NBomber suite holds the rigorous
rate assertions). Or poke it yourself:

```bash
docker compose up -d
dotnet run -- &
./load.sh        # or:
curl -s -o /dev/null -w '%{http_code}\n' localhost:5091/limited   # hammer this
curl -s localhost:5091/health
docker compose down
```

## Expected output

```
== 1. Rate limit: 30-request burst against a 5 req/s cluster ==
  client saw: 7x200 23x429 | vendor saw: 7 requests
== 2. Vendor 429 + Retry-After: the cluster pauses ==
  r1=200 r2=429 r3=200 after 2002ms held r4=200
== 3. Circuit breaker: 500s open it, 503s answer, recovery closes it ==
  f1..f6: 500 500 500 500 503 503 | vendor saw: 4 requests
== 4. Credential health ==
  /health: Healthy
```

The vendor's own counters are the witness: the burst never reaches `/limited`'s vendor,
the four failures open `/flaky`'s circuit and freeze its counter, and the pause on
`/vendor` lasts exactly the advertised `Retry-After`.

## Configuration

Everything above lives in one `CredProx` section — `Throttling`, `Resilience` and
`Health` blocks with per-cluster overrides; all three knobs are validated at startup, so
a bad limit fails the deploy instead of surprising you at 3 a.m. See
[appsettings.json](appsettings.json).

## Production notes

- Limits are per cluster, never global — one hot route cannot starve the others.
- `MaxPause` caps the vendor-throttle pause so a hostile `Retry-After` header cannot wedge
  a cluster; work beyond `MaxQueueWait` gets 429 rather than waiting forever.
- The circuit breaker judges the failure ratio on failure outcomes, and `MaxRetries: 0`
  here keeps the counting honest; retries (idempotent methods only) are the default
  elsewhere.
- The health token probe goes through the token cache, so a healthy credential costs the
  vendor nothing.

## Verify it

One test per behaviour, driving the real host over real sockets from
`tests/CredProx.SampleSmokes` against WireMock's three personalities:

```bash
dotnet test tests/CredProx.SampleSmokes --filter Sample=Operations
# or the one-line wrapper:
cd samples/Operations && ./smoke.sh
```

The tests: the 30-request burst against `/limited` sheds to 429 and the vendor's counter
proves it never saw the burst; the vendor 429 pauses the `/vendor` cluster for the
advertised `Retry-After` and traffic recovers; four `/flaky` failures open the circuit
(503s, counter frozen) and the half-open probe closes it; `/health` reports Healthy.
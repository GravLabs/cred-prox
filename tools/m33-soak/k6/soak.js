// M33 soak workload (plan §5.5): mixed credential types x mixed callers + SSE, bounded VUs.
// Caller keys come from the per-run keys file written by init-secrets.sh (never committed).
// Slice 4 adds the release-shape family coverage: hmac/jwt/tokx routes (Hmac, JwtAssertion,
// TokenExchange — every credential family that can run offline) and the agent-style
// multi-turn scenario (one iteration = a short conversational burst of proxied turns).
import http from 'k6/http';
import { check, sleep } from 'k6';
import { Counter } from 'k6/metrics';
import exec from 'k6/execution'; // k6 1.x removed __iter - iteration counter comes from here

const keys = JSON.parse(open('/soak/keys.txt'));
const BASE = 'http://soakhost:8080';
const scrubMiss = new Counter('scrub_miss');

// Duration comes from SOAK_MINUTES (env), NOT k6 CLI --duration/--vus: those replace the
// scenario executors entirely (k6 warns "cli level configuration overrode scenarios").
// k6 1.x trend stats: p50/p95/p95 are not valid names - use med and p(95)/p(99).
const DURATION = (__ENV.SOAK_MINUTES || '240') + 'm';

export const options = {
  scenarios: {
    cc:    { executor: 'constant-arrival-rate', rate: 40, timeUnit: '1s', duration: DURATION,
             preAllocatedVUs: 10, maxVUs: 12, exec: 'cc' },
    gen1:  { executor: 'constant-arrival-rate', rate: 25, timeUnit: '1s', duration: DURATION,
             preAllocatedVUs: 6, maxVUs: 8, exec: 'gen1' },
    login: { executor: 'constant-arrival-rate', rate: 2, timeUnit: '1s', duration: DURATION,
             preAllocatedVUs: 3, maxVUs: 4, exec: 'login' },
    sse:   { executor: 'constant-arrival-rate', rate: 2, timeUnit: '1s', duration: DURATION,
             preAllocatedVUs: 3, maxVUs: 4, exec: 'sse' },
    // Agent-style multi-turn: ~1 conversation/s, four turns each with think time -
    // sustained concurrent sessions, not just per-request arrival. NOTE for the gate:
    // one iteration here is FOUR requests, so the per-request counters (http_reqs and
    // checks) - not `iterations` - are what the host log's proxy total must equal.
    turns: { executor: 'constant-arrival-rate', rate: 1, timeUnit: '1s', duration: DURATION,
             preAllocatedVUs: 2, maxVUs: 3, exec: 'turns' },
    hmac:  { executor: 'constant-arrival-rate', rate: 2, timeUnit: '1s', duration: DURATION,
             preAllocatedVUs: 2, maxVUs: 3, exec: 'hmac' },
    jwt:   { executor: 'constant-arrival-rate', rate: 2, timeUnit: '1s', duration: DURATION,
             preAllocatedVUs: 2, maxVUs: 3, exec: 'jwt' },
    tokx:  { executor: 'constant-arrival-rate', rate: 2, timeUnit: '1s', duration: DURATION,
             preAllocatedVUs: 2, maxVUs: 3, exec: 'tokx' },
  },
  summaryTrendStats: ['avg', 'min', 'med', 'p(95)', 'p(99)', 'max'],
};

// Mid-run abort for STEADY windows only (runner sets SOAK_STRICT=1): a dead upstream must
// not run blind for an hour. Fault windows deliberately stay ungated - elevated errors
// ARE the observation there. k6 1.4 takes abortOnFail as a BOOL (the 'movingAverage(N)'
// string form is a newer k6 and fails option parsing); the rate threshold is the
// run-cumulative one, and delayAbortEval demands the breach persist 60 s before aborting.
// Steady error rate is ~0, so a sustained 5%-cumulative breach means the stack is dying.
if (__ENV.SOAK_STRICT === '1') {
  options.thresholds = {
    http_req_failed: [{ threshold: 'rate<0.05', abortOnFail: true, delayAbortEval: '60s' }],
  };
}

function hdr(keyId) {
  // X-CredProx-Key is CallerKeyOptions' default HeaderName — what an enforcing host
  // reads when nothing overrides CredProx:CallerAuth:HeaderName. The 2026-11-19
  // 13:53Z run sent 'x-api-key' here instead: every one of its 993,604 requests was
  // a 401 "No caller API key was presented" and nothing was ever proxied.
  return { headers: { 'X-CredProx-Key': keyId } };
}

export function cc() {
  // No per-iteration query params: unique URLs = one metric series each (k6 warns past
  // 100k; a 4 h soak would drown the metrics engine). Static per-scenario probe only.
  const r = http.get(`${BASE}/cc/echo?probe=cc`, hdr(keys.b));
  check(r, { 'cc 200': (x) => x.status === 200 });
  noSentinelInBody(r);
}

export function gen1() {
  const r = http.get(`${BASE}/vendor/echo?probe=gen1`, hdr(keys.a));
  check(r, { 'gen1 200': (x) => x.status === 200 });
  noSentinelInBody(r);
}

export function login() {
  const r = http.get(`${BASE}/login-api/echo?probe=login`,
    { headers: { 'X-CredProx-Key': keys.c, 'X-API-Env': 'prod' } });
  check(r, { 'login 200': (x) => x.status === 200 });
  noSentinelInBody(r);
}

export function sse() {
  const r = http.get(`${BASE}/sse/stream`, hdr(keys.a));
  check(r, { 'sse 200': (x) => x.status === 200 });
  noSentinelInBody(r);
}

// Agent-style multi-turn burst: one VU iteration holds a session open across four
// proxied turns alternating two credential families, with think time between. This is
// the shape the plan asks for beyond per-request arrival: concurrent long-lived
// sessions on token caches and the scrubbing pipeline.
export function turns() {
  const t1 = http.get(`${BASE}/cc/echo?probe=t1`, hdr(keys.b));
  check(t1, { 'turn1 200': (x) => x.status === 200 }); noSentinelInBody(t1);
  sleep(0.15);
  const t2 = http.get(`${BASE}/vendor/echo?probe=t2`, hdr(keys.a));
  check(t2, { 'turn2 200': (x) => x.status === 200 }); noSentinelInBody(t2);
  sleep(0.15);
  const t3 = http.get(`${BASE}/cc/echo?probe=t3`, hdr(keys.b));
  check(t3, { 'turn3 200': (x) => x.status === 200 }); noSentinelInBody(t3);
  sleep(0.15);
  const t4 = http.get(`${BASE}/vendor/echo?probe=t4`, hdr(keys.a));
  check(t4, { 'turn4 200': (x) => x.status === 200 }); noSentinelInBody(t4);
}

export function hmac() {
  const r = http.get(`${BASE}/hmac/echo?probe=hmac`, hdr(keys.a));
  check(r, { 'hmac 200': (x) => x.status === 200 });
  noSentinelInBody(r);
}

export function jwt() {
  const r = http.get(`${BASE}/jwt/echo?probe=jwt`, hdr(keys.a));
  check(r, { 'jwt 200': (x) => x.status === 200 });
  noSentinelInBody(r);
}

// TokenExchange: the caller presents a canned inbound JWT (init-secrets.sh signs it with
// the run keypair); the host validates it against the stub JWKS, derives the subject and
// exchanges it at the stub token endpoint. The subject token is itself a bearer secret -
// the body must never carry it back.
export function tokx() {
  const r = http.get(`${BASE}/tokx/echo?probe=tokx`,
    { headers: { 'X-CredProx-Key': keys.a, 'Authorization': `Bearer ${keys.subjectJwt}` } });
  check(r, { 'tokx 200': (x) => x.status === 200 });
  noSentinelInBody(r);
}

// Caller-side scrub witness (§5.2 M20 doctrine): the reflected secret must never reach us.
function noSentinelInBody(r) {
  if (r.body && r.body.indexOf(keys.probeSecret) !== -1) {
    scrubMiss.add(1, { route: 'echo' });
  }
  if (r.body && r.body.indexOf(keys.subjectJwt) !== -1) {
    scrubMiss.add(1, { route: 'subject' });
  }
}

export function handleSummary(data) {
  // Real metric names: trend = http_req_duration, counter = http_reqs, gate = checks.
  // The gate signal is `checks`: its passes/fails are literal per-check results (pinned
  // empirically on the digest-pinned k6 v1.4.0 image: an always-TRUE check -> passes=1,
  // always-FALSE -> fails=1). http_req_failed is TRANSPORT-ONLY: 2 successful GETs plus
  // 1 connection-refused still reported {passes:3, fails:0, rate:1}. The all-401 run of
  // 2026-11-19 proves http_req_failed is not a load gate; it only carries transport
  // health (timeouts, refused connections) beside these columns.
  const m = data.metrics.http_req_duration || {};
  const c = (data.metrics.checks || {}).values || {};
  const checksPass = c.passes || 0;
  const checksFail = c.fails || 0;
  const total = checksPass + checksFail;
  // failed_rate is the CHECK-failure share (the response-status gate); zero iterations
  // or zero checks is a failure, never a green.
  const failedRate = total === 0 ? 1 : checksFail / total;
  const line = [
    new Date().toISOString(), (m.values || {}).med, (m.values || {})['p(95)'], (m.values || {})['p(99)'],
    failedRate,
    (data.metrics.scrub_miss || { values: { sum: 0 } }).values.sum,
    checksPass, checksFail,
  ].join(',');
  return {
    '/soak/k6-summary.json': JSON.stringify(data),
    '/soak/k6-line.csv': line + '\n',
    stdout: textSummary(data) + '\n',
  };
}

function textSummary(data) {
  return Object.keys(data.metrics)
    .filter((k) => ['http_req_duration', 'http_reqs', 'http_req_failed', 'checks', 'scrub_miss'].includes(k))
    .map((k) => `${k}: ${JSON.stringify(data.metrics[k].values)}`)
    .join('\n');
}

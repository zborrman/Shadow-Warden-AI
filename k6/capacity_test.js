/**
 * k6/capacity_test.js — how much load the stack carries before it degrades.
 * ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
 * Unlike load_test.js this script is meant for the production host, so it is
 * built to stop early rather than to find the crash point:
 *
 *   - every latency and error threshold aborts the run (abortOnFail);
 *   - /filter is sent only harmless text, each body made unique so the
 *     response cache (5 min) is not what gets measured, and the run stops at
 *     the first `allowed: false` — a blocked request is what starts the
 *     Evolution Engine (a paid model call), alerts and ERS records;
 *   - the default phase is a single dry request; spike and soak need
 *     ALLOW_HEAVY=1 on top of their phase name.
 *
 * Run it from inside the compose network, with the generator capped so it
 * does not compete with the gateway for the host:
 *
 *   docker run --rm --cpus 1 --memory 512m --network shadow-warden_warden-net \
 *     -v "$PWD/k6:/k6:ro" -e TARGET=filter -e PHASE=baseline \
 *     -e TENANT_ID=... -e WARDEN_API_KEY ... grafana/k6 run /k6/capacity_test.js
 *
 * Measured this way, the numbers leave out the proxy container, cloudflared,
 * TLS and every Cloudflare rule. They are the gateway's capacity, not the
 * public edge's.
 *
 * Environment
 *   TARGET       health | filter | storefront | portal         (default health)
 *   PHASE        dry | baseline | ramp | spike | soak          (default dry)
 *   ALLOW_HEAVY  must be "1" for spike and soak
 *   RAMP_MAX     top of the ramp in requests/second            (default 20)
 *   SOAK_RATE    steady rate for soak in requests/second       (default 5)
 *   BASE_URL     gateway                                       (default http://warden:8001)
 *   PORTAL_URL   portal (storefront pages)                     (default http://portal:3001)
 *   WARDEN_API_KEY  key of the test tenant                     (filter)
 *   TENANT_ID       that key's tenant; the body names it, and the gateway
 *                   refuses a body naming another tenant      (filter)
 *   STORE_SLUG      a published store                         (storefront)
 *   PORTAL_TOKEN    access token of a test portal account     (portal; lives 60 min)
 *
 * Before a run on the production host: add the test tenant to
 * EVOLUTION_EXCLUDED_TENANTS in .env, listing github-ci as well (the value
 * replaces the compose default, it does not add to it), e.g.
 * EVOLUTION_EXCLUDED_TENANTS=github-ci,loadtest-20261229, then
 * `docker compose restart warden`. The first-block abort below is the first
 * guard; this keeps the Evolution Engine's model away from the run as well.
 *
 * Cleanup after the run, all by the test tenant's id:
 *   1. remove its entry from data/api_keys.json;
 *   2. remove it from EVOLUTION_EXCLUDED_TENANTS in .env: set the line back to
 *      github-ci, or delete the line so the compose default (github-ci) applies;
 *   3. delete its rows from warden_core.filter_events (Postgres) and from
 *      billing_daily (/warden/data/billing.db), and the Redis key
 *      warden:quota:req:<tenant>:<YYYY-MM>;
 *   4. `docker compose restart warden`, so all four workers drop the key and
 *      the excluded-tenant list (both are read once at start);
 *   5. check the removed key is refused: POST /filter with it answers 401.
 * Nothing else needs cleaning: /filter writes no GSAM observation and nothing
 * to ClickHouse (only agent tool dispatch does, warden/sac/guard.py), and an
 * allowed request records no ERS event. Two kinds of Redis key expire by
 * themselves: the per-key rate-limit windows (slowapi, 1 min) and the response
 * cache (warden:filter:v2:*, 5 min).
 *
 * Limits that are not the hardware: the public storefront read is limited to
 * 120/min per client address, so from one generator `storefront` tops out
 * near 2 requests/second; a 429 there is the limiter, and the run aborts on it.
 */

import http from "k6/http";
import { check } from "k6";
import { Counter } from "k6/metrics";
import exec from "k6/execution";

const TARGET = (__ENV.TARGET || "health").toLowerCase();
const PHASE = (__ENV.PHASE || "dry").toLowerCase();
const BASE_URL = __ENV.BASE_URL || "http://warden:8001";
const PORTAL_URL = __ENV.PORTAL_URL || "http://portal:3001";
const RAMP_MAX = Number(__ENV.RAMP_MAX || 20);
const SOAK_RATE = Number(__ENV.SOAK_RATE || 5);

const TARGETS = ["health", "filter", "storefront", "portal"];
const PHASES = ["dry", "baseline", "ramp", "spike", "soak"];
if (!TARGETS.includes(TARGET)) throw new Error(`TARGET must be one of ${TARGETS.join(", ")}`);
if (!PHASES.includes(PHASE)) throw new Error(`PHASE must be one of ${PHASES.join(", ")}`);
if ((PHASE === "spike" || PHASE === "soak") && __ENV.ALLOW_HEAVY !== "1") {
  throw new Error(`PHASE=${PHASE} also needs ALLOW_HEAVY=1`);
}
if (TARGET === "filter" && (!__ENV.WARDEN_API_KEY || !__ENV.TENANT_ID)) {
  throw new Error("TARGET=filter needs WARDEN_API_KEY and TENANT_ID of a test tenant");
}
if (TARGET === "storefront" && !__ENV.STORE_SLUG) throw new Error("TARGET=storefront needs STORE_SLUG");
if (TARGET === "portal" && !__ENV.PORTAL_TOKEN) throw new Error("TARGET=portal needs PORTAL_TOKEN");

// requests/second per stage; each stage is held long enough for memory and
// queues to settle before the next step up.
function rampStages(max) {
  const steps = [1, 2, 5, 10, 20, 40, 80].filter((r) => r <= max);
  return steps.map((r) => ({ target: r, duration: "3m" }));
}

function scenario() {
  const base = { exec: "run", preAllocatedVUs: 10, maxVUs: 100 };
  switch (PHASE) {
    case "dry":
      return { executor: "shared-iterations", vus: 1, iterations: 1, exec: "run" };
    case "baseline":
      return { ...base, executor: "constant-arrival-rate", rate: 1, timeUnit: "1s", duration: "2m" };
    case "ramp":
      return { ...base, executor: "ramping-arrival-rate", startRate: 1, timeUnit: "1s", stages: rampStages(RAMP_MAX) };
    case "spike":
      return { executor: "ramping-vus", exec: "run", startVUs: 0, stages: [
        { target: 100, duration: "30s" }, { target: 100, duration: "1m" }, { target: 0, duration: "30s" },
      ] };
    case "soak":
      return { ...base, executor: "constant-arrival-rate", rate: SOAK_RATE, timeUnit: "1s", duration: "30m" };
  }
}

// One evaluation delay for every abort: long enough that a single slow
// request at the start of a stage does not end the run.
const ABORT = { abortOnFail: true, delayAbortEval: "30s" };

export const options = {
  scenarios: { [`${TARGET}_${PHASE}`]: scenario() },
  thresholds: {
    http_req_failed: [{ threshold: "rate<0.01", ...ABORT }],
    http_req_duration: [{ threshold: "p(95)<2000", ...ABORT }],
    checks: [{ threshold: "rate>0.99", ...ABORT }],
    // A blocked /filter request starts paid and outward work. One is too many.
    filter_blocked: [{ threshold: "count<1", abortOnFail: true }],
  },
  summaryTrendStats: ["avg", "p(50)", "p(95)", "p(99)", "max"],
};

const filterBlocked = new Counter("filter_blocked");

// Plain business text with nothing a detector should flag: no addresses,
// numbers that look like cards, keys, or instructions to a model.
const CLEAN = [
  "Summarise the main points of our spring catalogue in three short bullet points.",
  "Write a friendly two-sentence note thanking a customer for a repeat order.",
  "List four questions a buyer usually asks about delivery times for furniture.",
  "Suggest a short product title for a cotton tea towel with a striped pattern.",
];

function nonce() {
  return `${exec.vu.idInTest}-${exec.scenario.iterationInTest}-${Date.now()}`;
}

function filterOnce() {
  const text = CLEAN[exec.scenario.iterationInTest % CLEAN.length];
  const body = JSON.stringify({
    // The trailing reference makes each body unique, so the cache is missed.
    content: `${text} Reference ${nonce()}.`,
    tenant_id: __ENV.TENANT_ID,
    context: { source: "capacity_test" },
  });
  const res = http.post(`${BASE_URL}/filter`, body, {
    headers: { "Content-Type": "application/json", "X-API-Key": __ENV.WARDEN_API_KEY },
    tags: { name: "filter" },
    timeout: "10s",
  });
  let allowed = null;
  if (res.status === 200) {
    try { allowed = res.json("allowed"); } catch (_) { allowed = null; }
  }
  if (allowed === false) {
    filterBlocked.add(1);
    // Thresholds are evaluated every few seconds; at 40 requests/second that
    // is dozens of blocked requests. Stop the whole test on this one.
    exec.test.abort("a /filter request was blocked: stop before more paid or outward work starts");
  }
  check(res, {
    "filter 200": (r) => r.status === 200,
    "filter allowed": () => allowed === true,
  });
}

export function run() {
  let res;
  switch (TARGET) {
    case "health":
      res = http.get(`${BASE_URL}/health`, { tags: { name: "health" }, timeout: "10s" });
      check(res, { "health 200": (r) => r.status === 200 });
      return;
    case "filter":
      filterOnce();
      return;
    case "storefront": {
      const slug = encodeURIComponent(__ENV.STORE_SLUG);
      // The page a buyer opens (portal, cached for 60 s) and the read behind it.
      res = http.get(`${PORTAL_URL}/s/${slug}`, { tags: { name: "storefront_page" }, timeout: "10s" });
      check(res, { "storefront page 200": (r) => r.status === 200 });
      res = http.get(`${BASE_URL}/m2m-store/storefront/${slug}`, { tags: { name: "storefront_api" }, timeout: "10s" });
      check(res, { "storefront api 200": (r) => r.status === 200 });
      return;
    }
    case "portal":
      res = http.get(`${BASE_URL}/portal/me`, {
        headers: { Authorization: `Bearer ${__ENV.PORTAL_TOKEN}` },
        tags: { name: "portal_me" },
        timeout: "10s",
      });
      check(res, { "portal me 200": (r) => r.status === 200 });
      return;
  }
}

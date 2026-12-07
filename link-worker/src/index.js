// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// reframex-link: the Worker behind POST https://reframex.jonsimo.com/link/cert (M496, route B).
//
// The phone-link helper on a tester's Mac asks for a publicly trusted certificate for its own name,
//     <ip-dashed>.<uid>.link.jonsimo.com        (a tiny DNS server on a VM answers that name with the Mac's LAN address)
// so Safari on the iPhone shows a padlock instead of the self-signed warning. The certificate is a wildcard for the
// tester only: *.<uid>.<LINK_BASE>, issued by Let's Encrypt with DNS-01.
//
//   POST /link/cert   {"key":"<gatekeeper key>","device_id":"<32 hex>"}
//                     200 {"uid":"k7q2m4x9ab","base":"link.jonsimo.com"}   (the helper builds <ip-dashed>.<uid>.<base>)
//   POST /link/cert   {"key":…,"device_id":…,"csr":"<PEM>"}
//                     200 {"uid":…,"base":…,"cert":"<PEM leaf + chain>"}
//                     200 {"uid":…,"base":…,"status":"pending","retry_after":15}     (repeat the SAME request)
//                     (a 502/503 also carries "reason": a short code such as dns_refused, acme_400_rateLimited, validation_failed_dns)
//                     400 bad request · 403 {"error":"not authorised"|"expired"|"seat taken"} · 429 · 502 · 503
//
// Who may ask: a live gatekeeper key seated to THIS Mac (the gatekeeper's /check answers 200). The key and the
// device id travel in the POST body only and are never logged, stored or echoed.
// The uid in the name is 10 base32 characters of HMAC(UID_HMAC_SECRET, normalised key): stable per key, no name or email
// in it (certificates are public in CT logs). The helper's private key never leaves the Mac: only its CSR comes here.
//
// Nothing is logged (observability is off). KV keeps only: the ACME account URL, an order's state for 1 hour,
// the finished certificate for 1 hour (public data), a TXT record id for cleanup, and a weekly counter.
// Secrets (set by Jon with `wrangler secret put`, on this Worker only): CF_DNS_TOKEN, CF_ZONE_ID, ACME_ACCOUNT_KEY,
// UID_HMAC_SECRET.

import { Acme, AcmeError, DIRECTORIES, importAccountKey } from "./acme.js";
import { addTxt, deleteTxt } from "./cf.js";
import { base32, csrDer, hex, sha256 } from "./b64.js";

// The names are settings (M510), so moving to another domain, or to a buyer's, needs no new code:
//   LINK_BASE  the domain the phone names live under: <ip-dashed>.<uid>.<LINK_BASE>   (default link.jonsimo.com)
//   ACME_BASE  where the DNS-01 TXT records go: <uid>.<ACME_BASE>; the DNS server CNAMEs _acme-challenge.<uid>.<LINK_BASE>
//              to it. It must be in the Cloudflare zone CF_ZONE_ID points at.                    (default acme.jonsimo.com)
const DEFAULT_LINK_BASE = "link.jonsimo.com";
const DEFAULT_ACME_BASE = "acme.jonsimo.com";
const HOST = /^(?=.{4,100}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
export function bases(env) {
  const link = String(env.LINK_BASE || DEFAULT_LINK_BASE).toLowerCase();
  const acme = String(env.ACME_BASE || DEFAULT_ACME_BASE).toLowerCase();
  return HOST.test(link) && HOST.test(acme) && link !== acme ? { link, acme } : null;
}
const MAX_BODY = 8192;
const BUDGET_MS = 25000;
const POLL_MS = 2000;
const SETTLE_MS = 8000;   // after the TXT is written, give Cloudflare's name servers time to serve it before Let's Encrypt looks
const RETRY_AFTER = 15;
const WEEKLY_CAP = 40;                 // Let's Encrypt allows 50 new certificates per registered domain per week
const GATEKEEPER = "https://alpha.vectordrift.io";
const GK_ORIGINS = /^https:\/\/(alpha\.vectordrift\.io|[a-z0-9-]+\.alpha-tracker-gatekeeper\.pages\.dev)$/;
const STATE_TTL = 3600;

function json(status, body) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" },
  });
}

// The gatekeeper's own normalise() (src/lib.js): upper case, drop whitespace - and _, I/L -> 1, O -> 0.
export function gkNormalise(raw) {
  return String(raw).toUpperCase().replace(/[\s\-_]/g, "").replace(/[IL]/g, "1").replace(/O/g, "0").slice(0, 128);
}

export async function uidFor(secret, normalisedKey) {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", k, new TextEncoder().encode("reframex-link:" + normalisedKey)));
  return base32(mac.slice(0, 7)).slice(0, 10);
}

function configured(env) {
  return typeof env.CF_DNS_TOKEN === "string" && env.CF_DNS_TOKEN.length >= 20 &&
    /^[0-9a-f]{32}$/.test(env.CF_ZONE_ID || "") &&
    typeof env.ACME_ACCOUNT_KEY === "string" && env.ACME_ACCOUNT_KEY.includes("PRIVATE KEY") &&
    typeof env.UID_HMAC_SECRET === "string" && env.UID_HMAC_SECRET.length >= 32 &&
    !!env.LINK_KV && !!bases(env);
}

async function limited(binding, request) {
  if (!binding || typeof binding.limit !== "function") return false;
  try { return !(await binding.limit({ key: request.headers.get("cf-connecting-ip") || "local" })).success; }
  catch { return false; }
}

async function readJsonBody(request) {
  if (!(request.headers.get("content-type") || "").toLowerCase().startsWith("application/json")) return null;
  if (Number(request.headers.get("content-length") || 0) > MAX_BODY) return null;
  let text;
  try { text = await request.text(); } catch { return null; }
  if (text.length > MAX_BODY) return null;
  try { const j = JSON.parse(text); return j && typeof j === "object" ? j : null; } catch { return null; }
}

// Is this a live gatekeeper key seated to this Mac? The same /check the plug-in uses. A huge `build` makes the
// gatekeeper answer "current" (no download link is minted); a held product answers 200 too, so the hold doesn't matter.
async function gatekeeper(env, key, deviceId) {
  const base = (env.GATEKEEPER_URL || GATEKEEPER).replace(/\/+$/, "");
  if (!GK_ORIGINS.test(base)) return { status: 503, error: "not configured" };
  let r, j = null;
  try {
    r = await fetch(base + "/check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key, version: "link", build: 2147483647, platform: "darwin-arm64", product: "reframex", device_id: deviceId }),
      signal: AbortSignal.timeout(10000),
    });
    j = await r.json().catch(() => null);
  } catch {
    return { status: 503, error: "gatekeeper unavailable" };
  }
  if (r.status === 403) {
    const e = j && j.error;
    return { status: 403, error: e === "expired" ? "expired" : e === "seat_taken" ? "seat taken" : "not authorised" };
  }
  if (r.status === 429) return { status: 429, error: "slow down" };
  if (r.status === 400) return { status: 400, error: "bad request" };
  if (!r.ok) return { status: 503, error: "gatekeeper unavailable" };
  return { ok: true };
}

async function openAcme(env) {
  const directoryUrl = DIRECTORIES[env.ACME_ENV === "staging" ? "staging" : "production"];
  const account = await importAccountKey(env.ACME_ACCOUNT_KEY);
  const kidKey = "kid:" + directoryUrl;
  const acme = new Acme({ directoryUrl, account, kid: (await env.LINK_KV.get(kidKey)) || "" });
  if (!acme.kid) {
    await acme.ensureAccount();
    await env.LINK_KV.put(kidKey, acme.kid);
  }
  return acme;
}

async function underCap(env, uid, t) {
  if (await env.LINK_KV.get("seen:" + uid)) return true;           // a renewal: same names, not counted by Let's Encrypt
  const wk = "wk:" + Math.floor(t / 604800);
  const n = Number((await env.LINK_KV.get(wk)) || 0);
  if (n >= WEEKLY_CAP) return false;
  await env.LINK_KV.put(wk, String(n + 1), { expirationTtl: 8 * 86400 });
  return true;
}

// A short code for WHY, so a first live run is diagnosable without logs. Letters, digits and _ only; never a secret,
// never a name: it is the stage plus (for Let's Encrypt) its error type, e.g. "acme_400_rateLimited", "dns_refused".
const tail = (t) => String(t || "").replace(/^.*:/, "").replace(/[^A-Za-z0-9]/g, "").slice(0, 40);
export function reasonOf(e) {
  if (e instanceof AcmeError) return e.message === "acme unavailable" ? "acme_unavailable" : `acme_${e.status || 0}${tail(e.type) ? "_" + tail(e.type) : ""}`;
  if (e && e.message === "dns refused") return "dns_refused";
  if (e && e.message === "dns unavailable") return "dns_unavailable";
  return "internal";
}

// Let's Encrypt's own words for a failed challenge (e.g. "DNS problem: NXDOMAIN looking up TXT for ..."): printable ASCII, 200 chars.
// Only hostnames and a DNS error; never a key or token.
const detailOf = (ch) => String((ch && ch.error && ch.error.detail) || "").replace(/[^\x20-\x7e]/g, "").slice(0, 200);

async function fail(env, skey, st, why = "order_invalid", detail = "") {
  if (st && st.txtId) { await deleteTxt(env, st.txtId); await env.LINK_KV.delete("txt:" + st.txtId); }
  await env.LINK_KV.delete(skey);       // the next request starts a fresh order
  return detail ? { error: "certificate not issued", reason: why, detail } : { error: "certificate not issued", reason: why };
}

// Moves one order along, for at most `budget` ms. Returns { cert } | { pending: true } | { error }.
async function advance(env, uid, der, opts) {
  const kv = env.LINK_KV;
  const { link: LINK_BASE, acme: ACME_BASE } = bases(env);
  const t = opts.now();
  const skey = `ord:${uid}:${hex(await sha256(der)).slice(0, 24)}`;
  let st = null;
  try { st = JSON.parse((await kv.get(skey)) || "null"); } catch { st = null; }
  if (st && st.cert) return { cert: st.cert };
  const acme = await openAcme(env);
  const save = () => kv.put(skey, JSON.stringify(st), { expirationTtl: STATE_TTL });
  if (!st) {
    if (!(await underCap(env, uid, t))) return { error: "too many certificates this week", status: 429 };
    const { orderUrl, order } = await acme.newOrder([`*.${uid}.${LINK_BASE}`]);
    if (!Array.isArray(order.authorizations) || !order.authorizations[0] || !order.finalize) throw new AcmeError("acme refused");
    st = { orderUrl, finalize: order.finalize, authz: order.authorizations[0], txtId: "", started: false, finalized: false };
    await save();
  }
  const deadline = opts.clock() + opts.budgetMs;
  for (;;) {
    const order = await acme.getOrder(st.orderUrl);
    if (order.status === "valid" && order.certificate) {
      const pem = await acme.certificate(order.certificate);
      if (!/-----BEGIN CERTIFICATE-----/.test(pem)) throw new AcmeError("acme refused");
      if (st.txtId) { await deleteTxt(env, st.txtId); await kv.delete("txt:" + st.txtId); }
      st.cert = pem; st.txtId = "";
      await save();
      await kv.put("seen:" + uid, "1", { expirationTtl: 100 * 86400 });
      return { cert: pem };
    }
    if (order.status === "invalid") {
      // Let's Encrypt marks the order invalid when the challenge fails; the challenge's own error says why.
      let why = "order_invalid", detail = "";
      try {
        const az = await acme.getAuthz(st.authz);
        const dch = (az.challenges || []).find((c) => c.type === "dns-01");
        if (tail(dch && dch.error && dch.error.type)) why = "validation_failed_" + tail(dch.error.type);
        detail = detailOf(dch);
      } catch { /* keep the generic code */ }
      return fail(env, skey, st, why, detail);
    }
    if (order.status === "ready" && !st.finalized) {
      await acme.finalize(st.finalize, der);
      st.finalized = true; await save();
    } else if (order.status === "pending") {
      const az = await acme.getAuthz(st.authz);
      const dch = (az.challenges || []).find((c) => c.type === "dns-01");
      if (az.status === "invalid") return fail(env, skey, st, "validation_failed" + (tail(dch && dch.error && dch.error.type) ? "_" + tail(dch.error.type) : ""), detailOf(dch));
      if (az.status === "pending") {
        const ch = dch;
        if (!ch || typeof ch.token !== "string") return fail(env, skey, st, "no_dns01");
        if (!st.txtId) {
          st.txtId = await addTxt(env, `${uid}.${ACME_BASE}`, await acme.dnsValue(ch.token));
          st.txtAt = opts.clock();
          await kv.put("txt:" + st.txtId, JSON.stringify({ t }), { expirationTtl: 2 * 86400 });
          await save();
        }
        if (!st.started && opts.clock() - (st.txtAt || 0) >= opts.settleMs) {
          await acme.startChallenge(ch.url);
          st.started = true; await save();
        }
      }
    }
    if (opts.clock() >= deadline) return { pending: true };
    await opts.sleep(POLL_MS);
  }
}

const REAL = { now: () => Math.floor(Date.now() / 1000), clock: () => Date.now(), sleep: (ms) => new Promise((r) => setTimeout(r, ms)), budgetMs: BUDGET_MS, settleMs: SETTLE_MS };

export async function cert(request, env, o = {}) {
  const opts = { ...REAL, ...o };
  if (request.method !== "POST") return json(405, { error: "method not allowed" });
  if (await limited(env.LINK_LIMIT, request)) return json(429, { error: "slow down" });
  if (!configured(env)) return json(503, { error: "not configured" });
  const body = await readJsonBody(request);
  if (!body || typeof body.key !== "string" || typeof body.device_id !== "string") return json(400, { error: "bad request" });
  const key = gkNormalise(body.key);
  if (!/^[0-9A-Z]{28}$/.test(key) || !/^[0-9a-f]{32}$/.test(body.device_id)) return json(400, { error: "bad request" });
  let der = null;
  if (body.csr !== undefined) {
    der = csrDer(body.csr);
    if (!der) return json(400, { error: "bad request" });
  }
  const g = await gatekeeper(env, key, body.device_id);
  if (!g.ok) return json(g.status, { error: g.error });
  const uid = await uidFor(env.UID_HMAC_SECRET, key);
  const base = bases(env).link;
  if (!der) return json(200, { uid, base });
  let r;
  try {
    r = await advance(env, uid, der, opts);
  } catch (e) {
    const reason = reasonOf(e);
    return reason === "acme_unavailable" || reason === "dns_unavailable" ? json(503, { error: "certificate service unavailable", reason })
      : json(502, { error: "certificate not issued", reason });
  }
  if (r.cert) return json(200, { uid, base, cert: r.cert });
  if (r.pending) return json(200, { uid, base, status: "pending", retry_after: RETRY_AFTER });
  return json(r.status || 502, r.reason ? (r.detail ? { error: r.error, reason: r.reason, detail: r.detail } : { error: r.error, reason: r.reason }) : { error: r.error });
}

// Daily: remove any TXT record whose order never finished (older than 2 hours).
export async function sweep(env, t = REAL.now()) {
  if (!configured(env)) return 0;
  let removed = 0, cursor;
  do {
    const page = await env.LINK_KV.list({ prefix: "txt:", cursor });
    for (const k of page.keys) {
      let v = null;
      try { v = JSON.parse((await env.LINK_KV.get(k.name)) || "null"); } catch { v = null; }
      if (!v || t - v.t > 7200) {
        await deleteTxt(env, k.name.slice(4));
        await env.LINK_KV.delete(k.name);
        removed++;
      }
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return removed;
}

export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname === "/link/cert") return cert(request, env);
    return json(404, { error: "not found" });
  },
  async scheduled(_event, env, ctx) { ctx.waitUntil(sweep(env)); },
};

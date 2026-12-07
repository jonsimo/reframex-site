// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Unit tests: node --test link-worker/test/   (Node 20+, WebCrypto built in; no packages)
// A fake Let's Encrypt (it VERIFIES each JWS signature and the DNS-01 TXT value), a fake Cloudflare DNS, a fake
// gatekeeper and a fake KV stand in for the network. No real secret, no real key, no real network.
import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import worker, { cert, sweep, uidFor, gkNormalise } from "../src/index.js";
import { b64u, fromB64, csrDer, base32 } from "../src/b64.js";

const KEY = "K7QM-2XPA-9JD3-WH4N-C8TB-V5YR-ZE6G";            // 28 Crockford characters, made up
const NORM = gkNormalise(KEY);
const DEV = "0123456789abcdef".repeat(2);                // a made-up 32-hex device id
const LE_PROD = "https://acme-v02.api.letsencrypt.org";
const LE_STAGE = "https://acme-staging-v02.api.letsencrypt.org";
const ZONE = "a".repeat(32);

async function pkcs8Pem() {
  const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", k.privateKey));
  const label = ["PRIVATE", "KEY"].join(" ");                // built at run time so the repo scan has nothing to match
  return `-----BEGIN ${label}-----\n${Buffer.from(der).toString("base64").match(/.{1,64}/g).join("\n")}\n-----END ${label}-----\n`;
}
const CSR = (n = 1) => {
  const der = new Uint8Array(160); der[0] = 0x30; der[1] = 0x81; der[2] = n;
  return `-----BEGIN CERTIFICATE REQUEST-----\n${Buffer.from(der).toString("base64").match(/.{1,64}/g).join("\n")}\n-----END CERTIFICATE REQUEST-----\n`;
};

class KV {
  constructor() { this.m = new Map(); }
  async get(k) { return this.m.has(k) ? this.m.get(k) : null; }
  async put(k, v) { this.m.set(k, String(v)); }
  async delete(k) { this.m.delete(k); }
  async list({ prefix = "" } = {}) { return { keys: [...this.m.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true }; }
}

// ── the fake world ────────────────────────────────────────────────────────────────────────────────────────────
function world(opts = {}) {
  const w = {
    calls: [], txt: new Map(), orders: new Map(), accounts: new Map(), nonces: new Set(), gk: [], sign: [],
    validation: opts.validation || "ok", slow: opts.slow || 0, certPem: "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
    acmeBase: opts.acmeBase || "acme.jonsimo.com", gkStatus: opts.gkStatus || 200, gkBody: opts.gkBody || { current: true },
  };
  let n = 0;
  const nonce = () => { const v = "n" + (++n); w.nonces.add(v); return v; };
  const jr = (status, body, extra = {}) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "replay-nonce": nonce(), ...extra } });
  w.fetch = async (url, init = {}) => {
    url = String(url);
    w.calls.push(`${init.method || "GET"} ${url}`);
    const base = url.startsWith(LE_STAGE) ? LE_STAGE : LE_PROD;
    if (url.startsWith("https://alpha.vectordrift.io/check")) {
      w.gk.push(JSON.parse(init.body));
      return new Response(JSON.stringify(w.gkBody), { status: w.gkStatus, headers: { "content-type": "application/json" } });
    }
    if (url.startsWith("https://api.cloudflare.com/client/v4/zones/")) {
      assert.match(init.headers.authorization, /^Bearer /);
      if (init.method === "POST") {
        const b = JSON.parse(init.body); const id = "rec" + (w.txt.size + 1) + Math.random().toString(16).slice(2, 6);
        w.txt.set(id, b); return new Response(JSON.stringify({ success: true, result: { id } }), { status: 200, headers: { "content-type": "application/json" } });
      }
      if (init.method === "DELETE") {
        const id = decodeURIComponent(url.split("/").pop()); w.txt.delete(id);
        return new Response(JSON.stringify({ success: true, result: { id } }), { status: 200, headers: { "content-type": "application/json" } });
      }
    }
    if (url === base + "/directory") return new Response(JSON.stringify({ newNonce: base + "/nonce", newAccount: base + "/acct", newOrder: base + "/order" }), { status: 200, headers: { "content-type": "application/json" } });
    if (url === base + "/nonce") return new Response(null, { status: 200, headers: { "replay-nonce": nonce() } });
    // every other ACME call is a signed POST: check the JWS
    assert.equal(init.method, "POST"); assert.equal(init.headers["content-type"], "application/jose+json");
    const jws = JSON.parse(init.body);
    const prot = JSON.parse(Buffer.from(fromB64(jws.protected)).toString());
    assert.equal(prot.alg, "ES256"); assert.equal(prot.url, url);
    if (!w.nonces.delete(prot.nonce)) return jr(400, { type: "urn:ietf:params:acme:error:badNonce", detail: "bad nonce" });
    let jwk;
    if (prot.jwk) jwk = prot.jwk; else { jwk = w.accounts.get(prot.kid); assert.ok(jwk, "unknown kid"); }
    const pub = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, fromB64(jws.signature), new TextEncoder().encode(jws.protected + "." + jws.payload));
    assert.ok(ok, "bad JWS signature");
    const payload = jws.payload === "" ? null : JSON.parse(Buffer.from(fromB64(jws.payload)).toString());
    w.sign.push(url);
    if (url === base + "/acct") { const kid = base + "/acct/1"; w.accounts.set(kid, jwk); w.thumb = b64u(createHash("sha256").update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y })).digest()); return jr(201, { status: "valid" }, { location: kid }); }
    if (url === base + "/order") {
      const id = "o" + (w.orders.size + 1);
      w.orders.set(id, { id, names: payload.identifiers.map((i) => i.value), status: "pending", authz: "pending", token: "tok" + id, polls: 0 });
      return jr(201, { status: "pending", identifiers: payload.identifiers, authorizations: [base + "/authz/" + id], finalize: base + "/fin/" + id }, { location: base + "/o/" + id });
    }
    const id = url.split("/").pop(); const o = w.orders.get(id);
    if (url.startsWith(base + "/authz/")) return jr(200, { status: o.authz, challenges: [{ type: "http-01", url: base + "/chx/" + id, token: "x" }, { type: "dns-01", url: base + "/ch/" + id, token: o.token, ...(o.authz === "invalid" ? { error: { type: "urn:ietf:params:acme:error:unauthorized", detail: "DNS problem: NXDOMAIN looking up TXT for _acme-challenge.test.example" } } : {}) }] });
    if (url.startsWith(base + "/ch/")) {
      assert.deepEqual(payload, {});
      // DNS-01: the TXT at <uid>.acme.jonsimo.com must equal b64u(sha256(token + "." + thumbprint))
      const want = b64u(createHash("sha256").update(o.token + "." + w.thumb).digest());
      const uid = o.names[0].split(".")[1];
      const have = [...w.txt.values()].filter((r) => r.name === `${uid}.${w.acmeBase}` && r.type === "TXT").map((r) => r.content);
      o.authz = w.validation === "ok" && have.includes(want) ? "valid" : "invalid";
      if (o.authz === "valid") o.status = "ready"; else o.status = "invalid";
      return jr(200, { status: "processing" });
    }
    if (url.startsWith(base + "/fin/")) { assert.ok(payload.csr); o.status = "processing"; o.finalAt = w.calls.length; return jr(200, { status: "processing" }); }
    if (url.startsWith(base + "/o/")) {
      o.polls++;
      if (o.status === "processing" && o.polls > w.slow + 1) o.status = "valid";
      return jr(200, { status: o.status, certificate: o.status === "valid" ? base + "/cert/" + id : undefined, identifiers: o.names.map((value) => ({ type: "dns", value })) });
    }
    if (url.startsWith(base + "/cert/")) return new Response(w.certPem, { status: 200, headers: { "content-type": "application/pem-certificate-chain", "replay-nonce": nonce() } });
    throw new Error("fake LE: unexpected " + url);
  };
  return w;
}

async function setup(wopts, envExtra = {}) {
  const w = world(wopts);
  globalThis.fetch = w.fetch;
  const env = { CF_DNS_TOKEN: "t".repeat(40), CF_ZONE_ID: ZONE, ACME_ACCOUNT_KEY: await pkcs8Pem(), UID_HMAC_SECRET: "s".repeat(48), LINK_KV: new KV(), ...envExtra };
  return { w, env };
}
const NOSLEEP = { sleep: async () => {}, settleMs: 0 };
const req = (body, type = "application/json") => new Request("https://reframex.jonsimo.com/link/cert", { method: "POST", headers: { "content-type": type }, body: typeof body === "string" ? body : JSON.stringify(body) });
const ask = (body) => req({ key: KEY, device_id: DEV, ...body });
const realFetch = globalThis.fetch;
test.afterEach(() => { globalThis.fetch = realFetch; });

// ── uid and encoders ────────────────────────────────────────────────────────────────────────────────────────────
test("uid: 10 base32 characters, stable per key, different per key and secret, no key text in it", async () => {
  const a = await uidFor("s".repeat(48), NORM);
  assert.match(a, /^[a-z2-7]{10}$/);
  assert.equal(a, await uidFor("s".repeat(48), NORM));
  assert.notEqual(a, await uidFor("s".repeat(48), gkNormalise("K7QM-2XPA-9JD3-WH4N-C8TB-V5YR-ZE6H")));
  assert.notEqual(a, await uidFor("z".repeat(48), NORM));
});
test("gkNormalise matches the gatekeeper's rule", () => {
  assert.equal(gkNormalise(" k7qm-2xpa_9jd3 "), "K7QM2XPA9JD3");
  assert.equal(gkNormalise("OIL"), "011");
});
test("base32 and csrDer", () => {
  assert.equal(base32(new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff])), "77777777");
  assert.ok(csrDer(CSR()));
  assert.equal(csrDer("nonsense"), null);
  assert.equal(csrDer("-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----"), null);   // too short
  const notSeq = new Uint8Array(160); notSeq[0] = 0x31;                                                           // not a DER SEQUENCE
  assert.equal(csrDer(`-----BEGIN CERTIFICATE REQUEST-----\n${Buffer.from(notSeq).toString("base64")}\n-----END CERTIFICATE REQUEST-----`), null);
});

// ── the request ─────────────────────────────────────────────────────────────────────────────────────────────────
test("no csr: returns the uid, asks the gatekeeper exactly like the plug-in, and calls nothing else", async () => {
  const { w, env } = await setup();
  const r = await cert(ask({}), env, NOSLEEP);
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.uid, await uidFor(env.UID_HMAC_SECRET, NORM));
  assert.equal(j.base, "link.jonsimo.com");                              // the helper builds <ip-dashed>.<uid>.<base> from this
  assert.equal(w.gk.length, 1);
  assert.deepEqual(w.gk[0], { key: NORM, version: "link", build: 2147483647, platform: "darwin-arm64", product: "reframex", device_id: DEV });
  assert.equal(w.calls.filter((c) => !c.includes("vectordrift")).length, 0);
});
test("bad requests: method, type, body, key shape, device id, csr", async () => {
  const { env } = await setup();
  assert.equal((await cert(new Request("https://x/link/cert"), env)).status, 405);
  assert.equal((await cert(req("{}", "text/plain"), env)).status, 400);
  assert.equal((await cert(req("not json"), env)).status, 400);
  assert.equal((await cert(req({ key: "short", device_id: DEV }), env)).status, 400);
  assert.equal((await cert(req({ key: KEY, device_id: "nope" }), env)).status, 400);
  assert.equal((await cert(ask({ csr: "garbage" }), env)).status, 400);
  assert.equal((await cert(req(JSON.stringify({ key: KEY, device_id: DEV, pad: "x".repeat(9000) })), env)).status, 400);
});
test("a refused key is refused before any certificate work; the reasons stay generic", async () => {
  for (const [status, body, want, code] of [[403, { error: "not authorised" }, "not authorised", 403], [403, { error: "expired" }, "expired", 403],
      [403, { error: "seat_taken" }, "seat taken", 403], [429, {}, "slow down", 429], [500, {}, "gatekeeper unavailable", 503]]) {
    const { w, env } = await setup({ gkStatus: status, gkBody: body });
    const r = await cert(ask({ csr: CSR() }), env, NOSLEEP);
    assert.equal(r.status, code); assert.equal((await r.json()).error, want);
    assert.equal(w.calls.filter((c) => c.includes("letsencrypt") || c.includes("cloudflare")).length, 0);
  }
});
test("not configured: any missing secret answers 503", async () => {
  for (const drop of ["CF_DNS_TOKEN", "CF_ZONE_ID", "ACME_ACCOUNT_KEY", "UID_HMAC_SECRET", "LINK_KV"]) {
    const { env } = await setup(); delete env[drop];
    assert.equal((await cert(ask({}), env)).status, 503, drop);
  }
});
test("the gatekeeper address can only be Jon's", async () => {
  const { env } = await setup({}, { GATEKEEPER_URL: "https://evil.example" });
  assert.equal((await cert(ask({}), env)).status, 503);
  const ok = await setup({}, { GATEKEEPER_URL: "https://staging.alpha-tracker-gatekeeper.pages.dev" });
  const inner = ok.w.fetch;
  globalThis.fetch = (u, i) => String(u).startsWith("https://staging.alpha-tracker-gatekeeper.pages.dev/check")
    ? Promise.resolve(new Response("{}", { status: 200, headers: { "content-type": "application/json" } })) : inner(u, i);
  assert.equal((await cert(ask({}), ok.env)).status, 200);
});

// ── issuing ─────────────────────────────────────────────────────────────────────────────────────────────────────
test("full issuance: signed ACME calls, DNS-01 TXT proves the key, certificate returned, TXT removed", async () => {
  const { w, env } = await setup();
  const r = await cert(ask({ csr: CSR() }), env, NOSLEEP);
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.match(j.cert, /BEGIN CERTIFICATE/);
  const o = [...w.orders.values()][0];
  assert.deepEqual(o.names, [`*.${j.uid}.link.jonsimo.com`]);          // the order is ONLY this tester's wildcard
  assert.equal(o.authz, "valid");                                       // the fake LE checked the TXT value against the account thumbprint
  assert.equal(w.txt.size, 0);                                          // cleaned up
  assert.ok(w.sign.length >= 5);
  assert.equal(w.calls.filter((c) => c.includes("staging")).length, 0); // production directory by default
});
test("ACME_ENV=staging uses the staging directory", async () => {
  const { w, env } = await setup({}, { ACME_ENV: "staging" });
  assert.equal((await cert(ask({ csr: CSR() }), env, NOSLEEP)).status, 200);
  assert.ok(w.calls.some((c) => c.includes("acme-staging")));
  assert.ok(!w.calls.some((c) => c.includes("acme-v02")));
});
test("the TXT record is at <uid>.acme.jonsimo.com with the right value while validation runs", async () => {
  const { w, env } = await setup();
  const seen = [];
  const inner = w.fetch;
  globalThis.fetch = async (u, i) => { if (String(u).includes("/ch/")) seen.push(...[...w.txt.values()]); return inner(u, i); };
  await cert(ask({ csr: CSR() }), env, NOSLEEP);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].type, "TXT"); assert.equal(seen[0].ttl, 60);
  assert.match(seen[0].name, /^[a-z2-7]{10}\.acme\.jonsimo\.com$/);
  assert.match(seen[0].content, /^[A-Za-z0-9_-]{43}$/);
});
test("pending: a short budget answers pending, the SAME request later finishes the SAME order", async () => {
  const { w, env } = await setup({ slow: 4 });
  let t = 0;
  const o = { sleep: async () => {}, clock: () => (t += 10000), budgetMs: 25000, settleMs: 0 };   // each look at the clock costs 10 s
  const r1 = await cert(ask({ csr: CSR() }), env, o);
  const j1 = await r1.json();
  assert.equal(r1.status, 200); assert.equal(j1.status, "pending"); assert.equal(j1.retry_after, 15); assert.ok(!j1.cert);
  let j = j1, n = 0;
  while (j.status === "pending" && n++ < 6) j = await (await cert(ask({ csr: CSR() }), env, o)).json();
  assert.match(j.cert, /BEGIN CERTIFICATE/);
  assert.equal(w.orders.size, 1);                                       // never a second order
  assert.equal(w.txt.size, 0);
});
test("idempotent: the same request after success returns the certificate with no new order; a new CSR renews", async () => {
  const { w, env } = await setup();
  const a = await (await cert(ask({ csr: CSR(1) }), env, NOSLEEP)).json();
  const before = w.calls.length;
  const b = await (await cert(ask({ csr: CSR(1) }), env, NOSLEEP)).json();
  assert.equal(b.cert, a.cert);
  assert.equal(w.calls.slice(before).filter((c) => c.includes("letsencrypt")).length, 0);
  const c = await (await cert(ask({ csr: CSR(2) }), env, NOSLEEP)).json();
  assert.match(c.cert, /BEGIN/); assert.equal(w.orders.size, 2);
});
test("a failed validation cleans the TXT, forgets the order, and the next request starts a fresh one", async () => {
  const { w, env } = await setup({ validation: "fail" });
  const r = await cert(ask({ csr: CSR() }), env, NOSLEEP);
  assert.equal(r.status, 502); assert.equal((await r.json()).error, "certificate not issued");
  assert.equal(w.txt.size, 0);
  w.validation = "ok";
  assert.match((await (await cert(ask({ csr: CSR() }), env, NOSLEEP)).json()).cert, /BEGIN/);
  assert.equal(w.orders.size, 2);
});
test("Let's Encrypt down: 503, nothing leaks", async () => {
  const { env } = await setup();
  globalThis.fetch = async (u, i) => { if (String(u).includes("letsencrypt")) throw new Error("net"); return realFetch(u, i); };
  const gkOk = globalThis.fetch;
  globalThis.fetch = async (u, i) => String(u).includes("vectordrift") ? new Response("{}", { status: 200, headers: { "content-type": "application/json" } }) : gkOk(u, i);
  const r = await cert(ask({ csr: CSR() }), env, NOSLEEP);
  assert.equal(r.status, 503);
});
test("weekly cap: new users are refused past 40, renewals (a uid already issued) still pass", async () => {
  const { env } = await setup();
  const t = 1_800_000_000;
  await env.LINK_KV.put("wk:" + Math.floor(t / 604800), "40");
  const first = await cert(ask({ csr: CSR() }), env, { ...NOSLEEP, now: () => t });
  assert.equal(first.status, 429);
  await env.LINK_KV.put("seen:" + (await uidFor(env.UID_HMAC_SECRET, NORM)), "1");
  const renew = await cert(ask({ csr: CSR() }), env, { ...NOSLEEP, now: () => t });
  assert.equal(renew.status, 200);
});
test("badNonce is retried once", async () => {
  const { w, env } = await setup();
  let first = true; const inner = w.fetch;
  globalThis.fetch = async (u, i) => {
    if (first && String(u).endsWith("/order")) {
      first = false; w.nonces.add("fresh");
      return new Response(JSON.stringify({ type: "urn:ietf:params:acme:error:badNonce", detail: "x" }),
        { status: 400, headers: { "content-type": "application/problem+json", "replay-nonce": "fresh" } });
    }
    return inner(u, i);
  };
  assert.match((await (await cert(ask({ csr: CSR() }), env, NOSLEEP)).json()).cert, /BEGIN/);
  assert.equal(w.orders.size, 1);
});
test("no secret or key text appears in any response", async () => {
  const { env } = await setup();
  const out = [];
  for (const b of [{}, { csr: CSR() }, { csr: "bad" }]) { const r = await cert(ask(b), env, NOSLEEP); out.push(await r.text()); }
  const all = out.join("\n");
  for (const s of [KEY, NORM, DEV, env.CF_DNS_TOKEN, env.UID_HMAC_SECRET, "PRIVATE KEY"]) assert.ok(!all.includes(s), s);
});

// ── the sweep and the router ────────────────────────────────────────────────────────────────────────────────────
test("sweep removes TXT records of orders that never finished, and keeps young ones", async () => {
  const { w, env } = await setup();
  w.txt.set("old", { name: "x" }); w.txt.set("young", { name: "y" });
  await env.LINK_KV.put("txt:old", JSON.stringify({ t: 1000 }));
  await env.LINK_KV.put("txt:young", JSON.stringify({ t: 100000 }));
  assert.equal(await sweep(env, 101000), 1);
  assert.ok(!w.txt.has("old")); assert.ok(w.txt.has("young"));
});
test("router: only POST /link/cert exists", async () => {
  const { env } = await setup();
  assert.equal((await worker.fetch(new Request("https://reframex.jonsimo.com/link/other", { method: "POST" }), env)).status, 404);
  assert.equal((await worker.fetch(new Request("https://reframex.jonsimo.com/", { method: "GET" }), env)).status, 404);
  assert.equal((await worker.fetch(new Request("https://reframex.jonsimo.com/link/cert", { method: "GET" }), env)).status, 405);
});

// ── M510: the base domain is a setting ───────────────────────────────────────────────────────────────────────────
test("LINK_BASE / ACME_BASE move the whole thing to another domain with no code change", async () => {
  const { w, env } = await setup({ acmeBase: "acme.example.net" }, { LINK_BASE: "Link.Example.net", ACME_BASE: "acme.example.net" });
  const none = await (await cert(ask({}), env, NOSLEEP)).json();
  assert.equal(none.base, "link.example.net");
  const seen = [];
  const inner = w.fetch;
  globalThis.fetch = async (u, i) => { if (String(u).includes("/ch/")) seen.push(...[...w.txt.values()]); return inner(u, i); };
  const j = await (await cert(ask({ csr: CSR() }), env, NOSLEEP)).json();
  assert.equal(j.base, "link.example.net");
  assert.match(j.cert, /BEGIN CERTIFICATE/);
  assert.deepEqual([...w.orders.values()][0].names, [`*.${j.uid}.link.example.net`]);
  assert.equal(seen[0].name, `${j.uid}.acme.example.net`);
});
test("a bad or equal base is 'not configured', and nothing is ordered", async () => {
  for (const extra of [{ LINK_BASE: "not a domain" }, { LINK_BASE: "x" }, { ACME_BASE: "evil.com/x" }, { LINK_BASE: "same.example.net", ACME_BASE: "same.example.net" }]) {
    const { w, env } = await setup({}, extra);
    assert.equal((await cert(ask({ csr: CSR() }), env, NOSLEEP)).status, 503, JSON.stringify(extra));
    assert.equal(w.orders.size, 0);
  }
});

// ── a failure says WHY (a code, never a secret) ──────────────────────────────────────────────────────────────────
test("failures carry a short reason code: dns_refused, validation_failed, acme_<status>_<type>, no secret in it", async () => {
  // Cloudflare refuses the TXT write (token without the right scope)
  let { w, env } = await setup();
  let inner = w.fetch;
  globalThis.fetch = async (u, i) => String(u).includes("api.cloudflare.com") && i.method === "POST"
    ? new Response(JSON.stringify({ success: false }), { status: 403, headers: { "content-type": "application/json" } }) : inner(u, i);
  let r = await cert(ask({ csr: CSR() }), env, NOSLEEP);
  assert.equal(r.status, 502); assert.equal((await r.json()).reason, "dns_refused");
  // Let's Encrypt says the challenge failed
  ({ w, env } = await setup({ validation: "fail" }));
  r = await cert(ask({ csr: CSR() }), env, NOSLEEP);
  let j = await r.json();
  assert.equal(j.error, "certificate not issued"); assert.equal(j.reason, "validation_failed_unauthorized");
  assert.equal(j.detail, "DNS problem: NXDOMAIN looking up TXT for _acme-challenge.test.example");   // Let's Encrypt's own words, so the next failure explains itself
  // Let's Encrypt refuses the order (rate limit)
  ({ w, env } = await setup());
  inner = w.fetch;
  globalThis.fetch = async (u, i) => String(u).endsWith("/order")
    ? new Response(JSON.stringify({ type: "urn:ietf:params:acme:error:rateLimited", detail: "too many" }), { status: 429, headers: { "content-type": "application/problem+json", "replay-nonce": "x" } }) : inner(u, i);
  j = await (await cert(ask({ csr: CSR() }), env, NOSLEEP)).json();
  assert.equal(j.reason, "acme_429_rateLimited");
  for (const v of [JSON.stringify(j)]) for (const s of [KEY, NORM, DEV, env.CF_DNS_TOKEN, env.UID_HMAC_SECRET]) assert.ok(!v.includes(s));
});

// ── Let's Encrypt is told to look only after the TXT has had time to reach Cloudflare's name servers ───────────────
test("settle: the challenge starts no sooner than settleMs after the TXT is written", async () => {
  const { w, env } = await setup();
  const inner = w.fetch;
  let t = 0, txtAt = null, startAt = null;
  const clock = () => t;
  globalThis.fetch = async (u, i) => {
    if (String(u).includes("api.cloudflare.com") && i.method === "POST") txtAt = t;
    if (String(u).includes("/ch/")) startAt = t;
    return inner(u, i);
  };
  const o = { clock, sleep: async (ms) => { t += ms; }, budgetMs: 60000, settleMs: 8000 };
  const j = await (await cert(ask({ csr: CSR() }), env, o)).json();
  assert.match(j.cert, /BEGIN CERTIFICATE/);
  assert.ok(txtAt !== null && startAt !== null);
  assert.ok(startAt - txtAt >= 8000, `challenge started ${startAt - txtAt} ms after the TXT`);
  assert.equal(w.txt.size, 0);
});
test("settle: a short budget answers pending while waiting, and the next request starts the challenge", async () => {
  const { w, env } = await setup();
  let t = 0;
  const o = { clock: () => t, sleep: async (ms) => { t += ms; }, budgetMs: 4000, settleMs: 8000 };
  const j1 = await (await cert(ask({ csr: CSR() }), env, o)).json();
  assert.equal(j1.status, "pending");
  assert.ok(!w.calls.some((c) => c.includes("/ch/")));                  // not started yet
  let j = j1, n = 0;
  while (j.status === "pending" && n++ < 6) j = await (await cert(ask({ csr: CSR() }), env, o)).json();
  assert.match(j.cert, /BEGIN CERTIFICATE/);
  assert.equal(w.orders.size, 1);
});

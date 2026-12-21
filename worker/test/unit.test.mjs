// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Unit tests: node --test worker/test/   (Node 20+, WebCrypto built in; no packages)
import test from "node:test";
import assert from "node:assert/strict";
import worker, { check, download } from "../src/index.js";
import { readKey, revokedSet } from "../src/key.js";
import { makeTicket, readTicket, TICKET_SECONDS } from "../src/ticket.js";
import { update } from "../src/index.js";
import { validManifest } from "../src/releases.js";
import { createHash } from "node:crypto";
import { throwawayKey, issue } from "../scripts/test-keys.mjs";

const jon = await throwawayKey();
const other = await throwawayKey();
const SECRET = "x".repeat(48);
const PKG = new Uint8Array([0x78, 0x61, 0x72, 0x21, 1, 2, 3, 4]); // "xar!" + bytes: a stand-in .pkg

function env(extra = {}) {
  return {
    KEY_PUBLIC_HEX: jon.publicHex, DOWNLOAD_SECRET: SECRET, GITHUB_TOKEN: "test-token",
    RELEASE_REPO: "jonsimo/alpha-tracker-releases", RELEASE_TAG: "", REVOKED: "", BUILD_ENDS: "0",
    GITHUB_API: "https://gh.test", ...extra,
  };
}
const post = (body, type = "application/json") =>
  new Request("https://reframex.jonsimo.com/check", { method: "POST", headers: { "content-type": type }, body });

// A fake GitHub repo shared with Lazy: leh- builds (one newer by date), an rfx- pre-release with a higher build, an
// older rfx- build, and the newest real rfx- build. Only rfx-v0.2.0-b26120601 may ever be served (unless pinned).
const MANIFEST = { product: "jsi360reframe", channel: "alpha", version: "0.2.0", build: 26120601,
  asset: "ReframeX-alpha-0.2.0.pkg", sha256: createHash("sha256").update(PKG).digest("hex"), notes: "Faster Prepare." };
const OLD = { ...MANIFEST, version: "0.1.0", build: 26110101, asset: "ReframeX-alpha-0.1.0.pkg" };
let published = true, prerelease = false;
const rel = (tag, extra, files) => ({ tag_name: tag, draft: false, prerelease: false, ...extra,
  assets: files.map(([name, id]) => ({ name, url: `https://gh.test/assets/${id}` })) });
const RELEASES = () => published ? [
  rel("leh-v1.0.12", {}, [["Lazy.Editor.Helper.1.0.12.dmg", 50]]),                       // newest overall: a Lazy build
  rel("rfx-v0.3.0-b26129999", { prerelease: true }, [["ReframeX-alpha-0.3.0.pkg", 60], ["manifest.json", 61]]),
  rel("rfx-v0.2.0-b26120601", { prerelease }, [["ReframeX-alpha-0.2.0.pkg", 9], ["manifest.json", 10]]),
  rel("rfx-v0.1.0-b26110101", {}, [["ReframeX-alpha-0.1.0.pkg", 9], ["manifest.json", 11]]),
  rel("leh-v1.0.11", {}, [["Lazy.Editor.Helper.1.0.11.dmg", 51]]),
] : [];
const seen = [];
globalThis.fetch = async (url, init = {}) => {
  const h = new Headers(init.headers || {});
  const u = String(url);
  seen.push({ url: u, auth: h.get("authorization") });
  const R = "https://gh.test/repos/jonsimo/alpha-tracker-releases/releases";
  if (u === R + "/latest") throw new Error("the Worker must never ask GitHub for 'latest'");
  if (u.startsWith(R + "?")) return new Response(JSON.stringify(u.includes("page=1") ? RELEASES() : []));
  if (u.startsWith(R + "/tags/")) {
    const r = RELEASES().find((x) => x.tag_name === decodeURIComponent(u.slice((R + "/tags/").length)));
    return r ? new Response(JSON.stringify(r)) : new Response("{}", { status: 404 });
  }
  const m = /^https:\/\/gh\.test\/assets\/(\d+)$/.exec(u);
  if (m) return new Response(null, { status: 302, headers: { location: "https://storage.test/" + m[1] } });
  if (u === "https://storage.test/9") return new Response(PKG, { headers: { "content-length": String(PKG.length) } });
  if (u === "https://storage.test/10") return new Response(JSON.stringify(MANIFEST));
  if (u === "https://storage.test/11") return new Response(JSON.stringify(OLD));
  if (u === "https://storage.test/61") return new Response(JSON.stringify({ ...MANIFEST, version: "0.3.0", build: 26129999, asset: "ReframeX-alpha-0.3.0.pkg" }));
  return new Response("nope", { status: 404 });
};
const upd = (body) => new Request("https://reframex.jonsimo.com/update",
  { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

test("a good key gets a download link, and the link streams the .pkg without leaking the token", async () => {
  const key = await issue(jon.privateKey);
  const r = await check(post(JSON.stringify({ key: key.text })), env());
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.ok, true);
  assert.match(j.url, /^\/download\/[\w-]+\.[\w-]+$/);
  assert.equal(j.until, key.o.e);
  assert.ok(!JSON.stringify(j).includes(key.text) && !JSON.stringify(j).includes("Test Friend"), "no key or name back");
  seen.length = 0;
  const d = await download(new Request("https://reframex.jonsimo.com" + j.url), env(), j.url.slice(10));
  assert.equal(d.status, 200);
  assert.deepEqual(new Uint8Array(await d.arrayBuffer()), PKG);
  assert.match(d.headers.get("content-disposition"), /attachment; filename="ReframeX-alpha-0.2.0.pkg"/);
  assert.equal(j.version, "0.2.0");
  assert.equal(j.build, 26120601);
  assert.equal(seen.find((s) => s.url.startsWith("https://storage.test")).auth, null, "token never sent to storage");
  assert.equal(seen.find((s) => s.url.startsWith("https://gh.test/assets")).auth, "Bearer test-token");
});

test("every refused key gets the same 403", async () => {
  const t = Math.floor(Date.now() / 1000);
  const cases = {
    "signed by another key": (await issue(other.privateKey)).text,
    expired: (await issue(jon.privateKey, { i: t - 9 * 86400, e: t - 86400 })).text,
    "wrong product": (await issue(jon.privateKey, { p: "something-else" })).text,
    "wrong version": (await issue(jon.privateKey, { v: 1 })).text,
    junk: "hello",
    "JSIKEY1 prefix": (await issue(jon.privateKey)).text.replace("JSIKEY2", "JSIKEY1"),
    tampered: (await issue(jon.privateKey)).text.replace(/\.(.)/, (m, c) => "." + (c === "A" ? "B" : "A")),
  };
  for (const [name, text] of Object.entries(cases)) {
    const r = await check(post(JSON.stringify({ key: text })), env());
    assert.equal(r.status, 403, name);
    assert.deepEqual(await r.json(), { error: "not authorised" }, name);
  }
});

test("revoked and build-ended keys are refused; REVOKED also kills an issued link", async () => {
  const key = await issue(jon.privateKey);
  const ok = await (await check(post(JSON.stringify({ key: key.text })), env())).json();
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env({ REVOKED: `AAAAAAAAAAAAAAAA, ${key.k}` }))).status, 403);
  const t = Math.floor(Date.now() / 1000);
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env({ BUILD_ENDS: String(t - 1) }))).status, 403);
  const d = await download(new Request("https://x" + ok.url), env({ REVOKED: key.k }), ok.url.slice(10));
  assert.equal(d.status, 403);
});

test("tickets: forged, swapped and expired tickets are refused", async () => {
  const t = 1_800_000_000;
  const tk = await makeTicket(SECRET, "ABCDEFGHJKMNPQRS", t, { t: "rfx-v0.1.0-b1", a: "ReframeX-alpha-0.1.0.pkg" });
  assert.deepEqual(await readTicket(SECRET, tk, t + 10), { k: "ABCDEFGHJKMNPQRS", t: "rfx-v0.1.0-b1", a: "ReframeX-alpha-0.1.0.pkg" });
  assert.equal(await readTicket(SECRET, tk, t + TICKET_SECONDS), null, "15 minutes, then dead");
  assert.equal(await readTicket("y".repeat(48), tk, t + 10), null, "other secret");
  const [body, mac] = tk.split(".");
  const other = (await makeTicket(SECRET, "ZZZZZZZZZZZZZZZZ", t)).split(".")[0];
  assert.equal(await readTicket(SECRET, other + "." + mac, t + 10), null, "swapped body");
  assert.equal(await readTicket(SECRET, body + ".AAAA", t + 10), null);
  assert.equal(await readTicket(SECRET, "junk", t + 10), null);
});

test("not configured until Jon's public key, secrets and the release are all set", async () => {
  const key = await issue(jon.privateKey);
  for (const miss of ["KEY_PUBLIC_HEX", "DOWNLOAD_SECRET", "GITHUB_TOKEN", "RELEASE_REPO"]) {
    const r = await check(post(JSON.stringify({ key: key.text })), env({ [miss]: "" }));
    assert.equal(r.status, 503, miss);
  }
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env({ DOWNLOAD_SECRET: "short" }))).status, 503);
});

test("bad requests: not JSON, too big, no key, GET", async () => {
  assert.equal((await check(post("key=x", "application/x-www-form-urlencoded"), env())).status, 400);
  assert.equal((await check(post("{"), env())).status, 400);
  assert.equal((await check(post(JSON.stringify({ key: "x".repeat(5000) })), env())).status, 400);
  assert.equal((await check(post(JSON.stringify({})), env())).status, 400);
  assert.equal((await check(new Request("https://x/check"), env())).status, 405);
});

test("rate limit answers 429 and a broken limiter fails open", async () => {
  const key = await issue(jon.privateKey);
  const no = { limit: async () => ({ success: false }) };
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env({ CHECK_LIMIT: no }))).status, 429);
  const broken = { limit: async () => { throw new Error("x"); } };
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env({ CHECK_LIMIT: broken }))).status, 200);
});

test("pages get the security headers; the key never goes in a URL", async () => {
  const assets = { fetch: async () => new Response("<!doctype html>", { headers: { "content-type": "text/html" } }) };
  const r = await worker.fetch(new Request("https://reframex.jonsimo.com/"), env({ ASSETS: assets }));
  assert.match(r.headers.get("content-security-policy"), /default-src 'none'.*connect-src 'self'.*frame-ancestors 'none'/);
  assert.equal(r.headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(r.headers.get("cache-control"), "no-store");
  assert.equal((await worker.fetch(new Request("https://x/", { method: "POST" }), env({ ASSETS: assets }))).status, 405);
});

test("readKey and revokedSet basics", async () => {
  const key = await issue(jon.privateKey);
  assert.equal((await readKey(key.text, jon.publicHex)).k, key.k);
  assert.equal(await readKey(key.text, other.publicHex), null);
  assert.deepEqual([...revokedSet(" abcdefghjkmnpqrs,junk  ZZZZZZZZZZZZZZZZ ")], ["ABCDEFGHJKMNPQRS", "ZZZZZZZZZZZZZZZZ"]);
});

test("/update: newer build -> offer with sha256 and a working link; same or newer -> latest null", async () => {
  const key = await issue(jon.privateKey);
  const r = await update(upd({ key: key.text, version: "0.1", build: 26110101 }), env());
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.latest, "0.2.0"); assert.equal(j.build, 26120601); assert.equal(j.notes, "Faster Prepare.");
  assert.equal(j.sha256, MANIFEST.sha256);
  const d = await download(new Request("https://x" + j.url), env(), j.url.slice(10));
  assert.equal(createHash("sha256").update(new Uint8Array(await d.arrayBuffer())).digest("hex"), j.sha256);
  for (const build of [26120601, 26129999])
    assert.deepEqual(await (await update(upd({ key: key.text, version: "0.2.0", build }), env())).json(), { latest: null });
});

test("/update: bad, expired or revoked key -> 403; missing build -> 400; nothing published -> latest null", async () => {
  const t = Math.floor(Date.now() / 1000);
  const old = await issue(jon.privateKey, { i: t - 9e5, e: t - 1 });
  assert.equal((await update(upd({ key: old.text, version: "0.1", build: 1 }), env())).status, 403);
  const key = await issue(jon.privateKey);
  assert.equal((await update(upd({ key: key.text, version: "0.1", build: 1 }), env({ REVOKED: key.k }))).status, 403);
  assert.equal((await update(upd({ key: key.text, version: "0.1" }), env())).status, 400);
  published = false;
  assert.deepEqual(await (await update(upd({ key: key.text, version: "0.1", build: 1 }), env())).json(), { latest: null });
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env())).status, 503);
  published = true;
});

test("manifest rules", () => {
  const names = ["ReframeX-alpha-0.2.0.pkg", "manifest.json"];
  assert.ok(validManifest(MANIFEST, names));
  assert.ok(!validManifest({ ...MANIFEST, asset: "Other.pkg" }, names), "asset must be in the release");
  assert.ok(!validManifest({ ...MANIFEST, sha256: "abc" }, names));
  assert.ok(!validManifest({ ...MANIFEST, build: "26120601" }, names));
  assert.ok(!validManifest({ ...MANIFEST, asset: "../x.pkg" }, ["../x.pkg"]));
});

test("a pre-release is never served, not even when RELEASE_TAG pins it", async () => {
  const key = await issue(jon.privateKey);
  prerelease = true;
  assert.deepEqual(await (await update(upd({ key: key.text, version: "0.1.0", build: 26110101 }), env())).json(), { latest: null });
  // with the newest real rfx- build turned into a pre-release, the older rfx- build is the one served
  const j = await (await check(post(JSON.stringify({ key: key.text })), env())).json();
  assert.equal(j.version, "0.1.0");
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env({ RELEASE_TAG: "rfx-v0.3.0-b26129999" }))).status, 503, "a pinned pre-release is refused");
  prerelease = false;
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env())).status, 200);
});

test("shared repo: only rfx- releases, newest by BUILD; never Lazy's, never GitHub's 'latest'; RELEASE_TAG pins", async () => {
  const key = await issue(jon.privateKey);
  seen.length = 0;
  const j = await (await check(post(JSON.stringify({ key: key.text })), env())).json();
  assert.equal(j.version, "0.2.0"); assert.equal(j.build, 26120601);
  assert.ok(!seen.some((x) => x.url.endsWith("/releases/latest")));
  const d = await download(new Request("https://x" + j.url), env(), j.url.slice(10));
  assert.match(d.headers.get("content-disposition"), /ReframeX-alpha-0\.2\.0\.pkg/);
  const pinned = await (await check(post(JSON.stringify({ key: key.text })), env({ RELEASE_TAG: "rfx-v0.1.0-b26110101" }))).json();
  assert.equal(pinned.version, "0.1.0");
  assert.equal((await check(post(JSON.stringify({ key: key.text })), env({ RELEASE_TAG: "leh-v1.0.12" }))).status, 503, "a Lazy tag is never served");
  const forged = await makeTicket(SECRET, key.k, Math.floor(Date.now() / 1000), { t: "leh-v1.0.12", a: "Lazy.Editor.Helper.1.0.12.dmg" });
  assert.equal((await download(new Request("https://x/download/" + forged), env(), forged)).status, 502, "even a validly signed ticket can't fetch a Lazy file");
});

// ── M274: Lazy-style keys forwarded to Jon's gatekeeper ─────────────────────────────────────────────────────────
test("gatekeeper keys: forwarded by the page path, answers mapped, other origins refused", async () => {
  const before = globalThis.fetch;
  const sent = [];
  const GK = {
    "K7QM2XPA9DTHW3NBHFJ6R8CE5VYK": [200, { latest: "0.1.0-alpha1", build: 11, notes: "", url: "https://alpha.vectordrift.io/download/TOKtoken12345678",
                                           sha256: "a".repeat(64), label: "rfx-jon-simo", tester: "Jon Simo", expires: 1797073784 }],
    "AAAABBBBCCCCDDDDEEEEFFFFGGGG": [403, { error: "expired" }],
    "HHHHJJJJKKKKMMMMNNNNPPPPQQQQ": [403, { error: "not authorised" }],
    "RRRRSSSSTTTTVVVVWWWWXXXXYYYY": [200, { latest: "0", build: 0, current: true, label: "rfx-sam", tester: "Sam", expires: 1797073784 }],
    "5555666677778888999900001111": [200, { latest: "1", build: 1, url: "https://evil.example/download/x" }],
  };
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) !== "https://alpha.vectordrift.io/check") return before(url, init);
    const b = JSON.parse(init.body); sent.push(b);
    const a = GK[b.key];
    if (!a) throw new Error("network down");
    return new Response(JSON.stringify(a[1]), { status: a[0], headers: { "content-type": "application/json" } });
  };
  try {
    // works even before the JSIKEY2 public key is configured, and with dashes, spaces and lower case
    const ok = await check(post(JSON.stringify({ key: " k7qm-2xpa-9dth-w3nb-hfj6-r8ce-5vyk " })), env({ KEY_PUBLIC_HEX: "" }));
    assert.equal(ok.status, 200);
    const j = await ok.json();
    assert.deepEqual(j, { ok: true, url: "/download/gk/TOKtoken12345678", version: "0.1.0-alpha1", build: 11,
                          tester: "Jon Simo", label: "rfx-jon-simo", until: 1797073784 });
    assert.deepEqual(sent[0], { key: "K7QM2XPA9DTHW3NBHFJ6R8CE5VYK", version: "0", build: 0, platform: "darwin-arm64", product: "reframex" });
    assert.equal("device_id" in sent[0], false, "the page must never claim a Mac");
    const ex = await check(post(JSON.stringify({ key: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG" })), env());
    assert.equal(ex.status, 403); assert.equal((await ex.json()).error, "expired");
    const no = await check(post(JSON.stringify({ key: "HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP-QQQQ" })), env());
    assert.equal(no.status, 403); assert.equal((await no.json()).error, "not authorised");
    const nb = await check(post(JSON.stringify({ key: "RRRR-SSSS-TTTT-VVVV-WWWW-XXXX-YYYY" })), env());
    assert.equal(nb.status, 503); assert.deepEqual(await nb.json(), { error: "no build", tester: "Sam", label: "rfx-sam", until: 1797073784 });
    const evil = await check(post(JSON.stringify({ key: "5555-6666-7777-8888-9999-0000-1111" })), env());
    assert.equal(evil.status, 503, "a download link on any other host is never passed on");
    // a staging gatekeeper is allowed by name, anything else is refused before any request is made
    assert.equal((await check(post(JSON.stringify({ key: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG" })), env({ GATEKEEPER_URL: "https://evil.example" }))).status, 503);
    const down = await check(post(JSON.stringify({ key: "2222-3333-4444-5555-6666-7777-8888" })), env());
    assert.equal(down.status, 503); assert.equal((await down.json()).error, "gatekeeper unavailable");
    // JSIKEY2 keys still take the old path
    const key = await issue(jon.privateKey);
    assert.equal((await check(post(JSON.stringify({ key: key.text })), env())).status, 200);
  } finally {
    globalThis.fetch = before;
  }
});

test("gatekeeper download: streamed through this site, file name without 'alpha', bad tokens refused", async () => {
  const before = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    if (String(url) === "https://alpha.vectordrift.io/download/GoodToken1234567890")
      return new Response("PKGBYTES", { status: 200, headers: { "content-type": "application/octet-stream", "content-length": "8",
        "content-disposition": 'attachment; filename="ReframeX-alpha-0.1.0-alpha1.pkg"' } });
    if (String(url).startsWith("https://alpha.vectordrift.io/download/")) return new Response("gone", { status: 410 });
    return before(url, init);
  };
  try {
    const { gkDownload, cleanName } = await import("../src/index.js");
    const ok = await gkDownload(new Request("https://reframex.jonsimo.com/download/gk/GoodToken1234567890"), env(), "GoodToken1234567890");
    assert.equal(ok.status, 200); assert.equal(await ok.text(), "PKGBYTES");
    assert.equal(ok.headers.get("content-disposition"), 'attachment; filename="ReframeX-0.1.0.pkg"');
    assert.equal((await gkDownload(new Request("https://x/download/gk/OldToken1234567890"), env(), "OldToken1234567890")).status, 410);
    assert.equal((await gkDownload(new Request("https://x/download/gk/a%2Fb"), env(), "../x")).status, 404);
    assert.equal(cleanName("ReframeX alpha.pkg"), "ReframeX.pkg");
    assert.equal(cleanName("evil.exe"), "ReframeX.pkg");
  } finally { globalThis.fetch = before; }
});

test("gatekeeper disk image: offered when the release has one, streamed with ?a=dmg; without one the .pkg as before", async () => {
  const before = globalThis.fetch;
  const pkg = "https://alpha.vectordrift.io/download/DmgToken12345678", bad = "https://alpha.vectordrift.io/download/BadToken12345678";
  const GK = {
    "K7QM2XPA9DTHW3NBHFJ6R8CE5VYK": { latest: "0.1.4", build: 12, url: pkg, installer: { url: pkg + "?a=dmg", sha256: "b".repeat(64), name: "ReframeX-0.1.4.dmg" } },
    "AAAABBBBCCCCDDDDEEEEFFFFGGGG": { latest: "0.1.4", build: 12, url: bad, installer: { url: bad + "?a=zip" } },
  };
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    if (u === "https://alpha.vectordrift.io/check") return new Response(JSON.stringify(GK[JSON.parse(init.body).key]), { status: 200 });
    if (u === pkg + "?a=dmg") return new Response("DMGBYTES", { status: 200, headers: { "content-disposition": 'attachment; filename="ReframeX-0.1.4.dmg"' } });
    return before(url, init);
  };
  try {
    const { gkDownload, cleanName } = await import("../src/index.js");
    const j = await (await check(post(JSON.stringify({ key: "K7QM-2XPA-9DTH-W3NB-HFJ6-R8CE-5VYK" })), env())).json();
    assert.equal(j.url, "/download/gk/DmgToken12345678?a=dmg");
    assert.equal((await check(post(JSON.stringify({ key: "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG" })), env())).status, 503, "only ?a=dmg is passed on");
    const d = await gkDownload(new Request("https://reframex.jonsimo.com/download/gk/DmgToken12345678?a=dmg"), env(), "DmgToken12345678");
    assert.equal(await d.text(), "DMGBYTES"); assert.equal(d.headers.get("content-disposition"), 'attachment; filename="ReframeX-0.1.4.dmg"');
    assert.equal(cleanName("ReframeX-alpha-0.1.4.dmg"), "ReframeX-0.1.4.dmg");
  } finally { globalThis.fetch = before; }
});

// ── M496: /link/* is forwarded to the reframex-link Worker ───────────────────────────────────────────────────────
test("/link/cert: 503 until the LINK binding exists; then the request goes to it and its answer comes back with the security headers", async () => {
  const mk = () => new Request("https://reframex.jonsimo.com/link/cert", { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  const none = await worker.fetch(mk(), env());
  assert.equal(none.status, 503);
  let seen = null;
  const LINK = { fetch: async (r) => { seen = r; return new Response('{"uid":"abcdefghij"}', { status: 200, headers: { "content-type": "application/json" } }); } };
  const ok = await worker.fetch(mk(), env({ LINK }));
  assert.equal(ok.status, 200);
  assert.equal((await ok.json()).uid, "abcdefghij");
  assert.equal(new URL(seen.url).pathname, "/link/cert");
  assert.equal(ok.headers.get("x-content-type-options"), "nosniff");
  const down = await worker.fetch(mk(), env({ LINK: { fetch: async () => { throw new Error("x"); } } }));
  assert.equal(down.status, 503);
});

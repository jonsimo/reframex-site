// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// End to end against a LOCAL `wrangler dev` (never Cloudflare), from worker/:   node test/e2e-dev.mjs
// - a throwaway signing key (never Jon's), a fake GitHub on 127.0.0.1, test secrets in a gitignored .dev.vars;
// - the page, /check and /download go through the real Worker + static assets + rate limiter in workerd.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { writeFileSync, rmSync } from "node:fs";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { throwawayKey, issue } from "../scripts/test-keys.mjs";

const PORT = 8787, GH = 8790;
const PKG = Buffer.concat([Buffer.from("xar!"), Buffer.alloc(3 * 1024 * 1024, 7)]); // a 3 MB stand-in .pkg
const jon = await throwawayKey(), other = await throwawayKey();
const revoked = await issue(jon.privateKey);
let ghAuthOnStorage = "unset";

const MANIFEST = { product: "jsi360reframe", channel: "alpha", version: "0.2.0", build: 26120601,
  asset: "ReframeX-alpha-0.2.0.pkg", sha256: createHash("sha256").update(PKG).digest("hex"), notes: "e2e build" };
let ghCalls = 0;
const gh = createServer((req, res) => {
  ghCalls++;
  // a repo shared with Lazy: a newer leh- build, an rfx- pre-release with a higher build, and the real rfx- build
  const REL = "/repos/jonsimo/alpha-tracker-releases/releases";
  const RFX = { tag_name: "rfx-v0.2.0-b26120601", draft: false, prerelease: false, assets: [
    { name: "ReframeX-alpha-0.2.0.pkg", url: `http://127.0.0.1:${GH}/assets/1` },
    { name: "manifest.json", url: `http://127.0.0.1:${GH}/assets/2` }] };
  const LIST = [{ tag_name: "leh-v1.0.12", draft: false, prerelease: false, assets: [{ name: "Lazy.dmg", url: `http://127.0.0.1:${GH}/assets/9` }] },
    { tag_name: "rfx-v0.3.0-b26129999", draft: false, prerelease: true, assets: [{ name: "manifest.json", url: `http://127.0.0.1:${GH}/assets/9` }] },
    RFX];
  if (req.url.startsWith(REL) && req.headers.authorization !== "Bearer e2e-token") { res.writeHead(401).end(); return; }
  if (req.url === REL + "/latest") { res.writeHead(500).end(); return; }        // must never be asked
  if (req.url.startsWith(REL + "?")) {
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(req.url.includes("page=1") ? LIST : []));
  } else if (req.url === REL + "/tags/rfx-v0.2.0-b26120601") {
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(RFX));
  } else if (req.url === "/assets/2") {
    res.writeHead(302, { location: `http://127.0.0.1:${GH}/storage/2` }).end();
  } else if (req.url === "/storage/2") {
    res.writeHead(200, { "content-type": "application/octet-stream" }).end(JSON.stringify(MANIFEST));
  } else if (req.url === "/assets/1") {
    res.writeHead(302, { location: `http://127.0.0.1:${GH}/storage/1` }).end();
  } else if (req.url === "/storage/1") {
    ghAuthOnStorage = req.headers.authorization || null;
    res.writeHead(200, { "content-length": PKG.length }).end(PKG);
  } else res.writeHead(404).end();
}).listen(GH, "127.0.0.1");

writeFileSync("wrangler.e2e.toml", `name = "reframex-download-e2e"
main = "src/index.js"
compatibility_date = "2026-08-01"
[assets]
directory = "../site"
binding = "ASSETS"
run_worker_first = true
[observability]
enabled = false
[[ratelimits]]
name = "CHECK_LIMIT"
namespace_id = "36001"
simple = { limit = 10, period = 60 }
[[ratelimits]]
name = "DOWNLOAD_LIMIT"
namespace_id = "36002"
simple = { limit = 20, period = 60 }
[[ratelimits]]
name = "UPDATE_LIMIT"
namespace_id = "36003"
simple = { limit = 30, period = 60 }
[vars]
KEY_PUBLIC_HEX = "${jon.publicHex}"
REVOKED = "${revoked.k}"
BUILD_ENDS = "0"
RELEASE_REPO = "jonsimo/alpha-tracker-releases"
RELEASE_TAG = ""
GITHUB_API = "http://127.0.0.1:${GH}"
`);
writeFileSync(".dev.vars", `DOWNLOAD_SECRET="${"e2e".repeat(16)}"\nGITHUB_TOKEN="e2e-token"\n`);

const dev = spawn("npx", ["--yes", "wrangler@4.123.0", "dev", "-c", "wrangler.e2e.toml", "--port", String(PORT),
  "--ip", "127.0.0.1", "--local", "--show-interactive-dev-session=false"], { stdio: ["ignore", "pipe", "pipe"], detached: true });
let log = "";
dev.stdout.on("data", (d) => (log += d));
dev.stderr.on("data", (d) => (log += d));
const base = `http://127.0.0.1:${PORT}`;
// kill the whole process group: npx -> wrangler -> workerd, so no server is left holding the port
const cleanup = () => { try { process.kill(-dev.pid, "SIGTERM"); } catch {} gh.close(); rmSync("wrangler.e2e.toml", { force: true }); rmSync(".dev.vars", { force: true }); };

let ready = false;
for (let i = 0; i < 180 && !ready; i++) {
  await new Promise((r) => setTimeout(r, 1000));
  try { ready = (await fetch(base + "/")).ok; } catch {}
}
if (!ready) { console.log(log.slice(-3000)); cleanup(); throw new Error("wrangler dev did not start"); }

const results = [];
async function step(name, fn) {
  try { await fn(); results.push(["PASS", name]); } catch (e) { results.push(["FAIL", name + ": " + e.message]); }
}
const postKey = (key, ip = "10.0.0.1") => fetch(base + "/check", {
  method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": ip }, body: JSON.stringify({ key }) });

await step("page served with security headers + noindex", async () => {
  const r = await fetch(base + "/");
  const html = await r.text();
  assert.match(html, /<meta name="robots" content="noindex,nofollow">/);
  assert.match(r.headers.get("content-security-policy") || "", /default-src 'none'/);
  assert.equal(r.headers.get("x-robots-tag"), "noindex, nofollow");
  assert.equal(r.headers.get("cache-control"), "no-store");
  assert.match(html, /<span id="ver">v0\.2\.0 \u00b7 <\/span>Apple Silicon Mac/, "version line follows the newest release");
});
await step("logo, font and OG image served", async () => {
  for (const p of ["/reframex-logo.png", "/reframex-logo-text.png", "/fonts/Inter-subset.woff", "/og.jpg", "/favicon.svg"])
    assert.equal((await fetch(base + p)).status, 200, p);
});
let url;
await step("good key -> 200 + 15-min link; no key or name in the answer", async () => {
  const k = await issue(jon.privateKey);
  const r = await postKey(k.text);
  assert.equal(r.status, 200);
  const j = await r.json();
  url = j.url;
  assert.match(url, /^\/download\//);
  assert.ok(!JSON.stringify(j).includes("Test Friend"));
});
await step("link streams the .pkg byte for byte; token not sent to storage", async () => {
  const r = await fetch(base + url);
  assert.equal(r.status, 200);
  assert.match(r.headers.get("content-disposition"), /ReframeX-alpha-0\.2\.0\.pkg/);
  const b = Buffer.from(await r.arrayBuffer());
  assert.equal(b.length, PKG.length);
  assert.ok(b.equals(PKG));
  assert.equal(ghAuthOnStorage, null);
});
await step("expired / other key / junk / revoked -> the same 403", async () => {
  const t = Math.floor(Date.now() / 1000);
  for (const key of [(await issue(jon.privateKey, { i: t - 9e5, e: t - 1 })).text, (await issue(other.privateKey)).text, "junk", revoked.text]) {
    const r = await postKey(key, "10.0.0.2");
    assert.equal(r.status, 403);
    assert.deepEqual(await r.json(), { error: "not authorised" });
  }
});
await step("forged / damaged link -> 403 page", async () => {
  assert.equal((await fetch(base + url.slice(0, -3) + "AAA")).status, 403);
  assert.equal((await fetch(base + "/download/nonsense")).status, 403);
});
await step("rate limit: the 11th check in a minute from one IP -> 429", async () => {
  const codes = [];
  for (let i = 0; i < 12; i++) codes.push((await postKey("junk", "10.9.9.9")).status);
  assert.ok(codes.includes(429), "codes: " + codes.join(","));
  assert.equal((await postKey("junk", "10.9.9.10")).status, 403, "another IP is unaffected");
});
const postUpd = (body, ip = "10.0.1.1") => fetch(base + "/update", {
  method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": ip }, body: JSON.stringify(body) });
await step("/update: older build -> offer; its link's bytes match the manifest sha256", async () => {
  const k = await issue(jon.privateKey);
  const j = await (await postUpd({ key: k.text, version: "0.1", build: 26110101 })).json();
  assert.equal(j.latest, "0.2.0"); assert.equal(j.build, 26120601); assert.equal(j.sha256, MANIFEST.sha256);
  const b = Buffer.from(await (await fetch(base + j.url)).arrayBuffer());
  assert.equal(createHash("sha256").update(b).digest("hex"), j.sha256);
});
await step("/update: same build -> latest null; expired key -> 403", async () => {
  const k = await issue(jon.privateKey);
  assert.deepEqual(await (await postUpd({ key: k.text, version: "0.2.0", build: 26120601 })).json(), { latest: null });
  const t = Math.floor(Date.now() / 1000);
  assert.equal((await postUpd({ key: (await issue(jon.privateKey, { i: t - 9e5, e: t - 1 })).text, version: "0.1", build: 1 })).status, 403);
});
await step("key in a GET URL is not accepted", async () => {
  assert.equal((await fetch(base + "/check?key=x")).status, 405);
});

cleanup();
for (const [s, n] of results) console.log(s + "  " + n);
const failed = results.filter((r) => r[0] === "FAIL").length;
console.log(`e2e: ${results.length - failed}/${results.length} passed`);
process.exit(failed ? 1 : 0);

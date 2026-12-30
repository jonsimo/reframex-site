// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// reframex-download: the Cloudflare Worker behind reframex.jonsimo.com.
//
// It does three things, like Lazy Editor Helper's gatekeeper page does for lazy.jonsimo.com:
//   GET  /, /reframex-logo.png, …   the page (static assets in ../site), with strict security headers
//   POST /check            {"key":"XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX"}  forwarded to Jon's gatekeeper (see gatekeeperCheck)
//                          200 {"ok":true,"url":"https://alpha.vectordrift.io/download/<token>","tester","label","until",…}
//                          403 {"error":"expired"} or {"error":"not authorised"} · 503 {"error":"no build"} · 429 · 400
//   POST /check            {"key":"JSIKEY2...."}  (the earlier signed keys, until the switch is done)
//                          200 {"ok":true,"url":"/download/<ticket>","version":"…","until":<key end, seconds>}
//                          403 {"error":"not authorised"}   every refused key: bad signature, expired, revoked, ended
//                          400 {"error":"bad request"} · 405 · 429 {"error":"slow down"} · 503 {"error":"not configured"}
//                          503 {"error":"no build"} when nothing is published yet
//   POST /update           {"key":"JSIKEY2....","version":"0.1","build":26120601}   (the installed plug-in asks)
//                          200 {"latest":"0.2","build":26120801,"notes":"…","url":"/download/<ticket>","sha256":"…"}
//                          200 {"latest":null} when nothing is newer · 403 / 400 / 429 / 503 as /check
//   POST /link/cert        forwarded to the reframex-link Worker (service binding LINK, M496 route B: trusted certificates for
//                          the phone link). 503 {"error":"not configured"} until that binding exists. The DNS token and the
//                          ACME key live only in reframex-link, never here.
//   POST /form/open, /form/send   the tester form at /form. All of it is in form.js.
//   GET  /download/<ticket> streams the ONE notarized .pkg (the same file for every valid key) from the PRIVATE
//                          GitHub release, using a read-only token held as a Worker secret. The browser never sees
//                          where the file lives or the token.
//
// Builds: one GitHub release per build in RELEASE_REPO, the .pkg + manifest.json; newest = GitHub's "latest"
// release, or the RELEASE_TAG var to pin / roll back. See releases.js.
//
// It does NOT activate the key. Activation (one Mac per key) happens in the plug-in, against main's Worker
// reframex-activation. Here a key only has to be signed by Jon's key, not expired, not revoked, and the build not ended.
//
// Nothing is logged: no key, no name, no IP. (observability is off in wrangler.toml; there is no console.* here.)
// The IP is used only as the rate limiter's counter key, inside Cloudflare's own rate-limit binding.

import { readKey, keyIsUsable } from "./key.js";
import { makeTicket, readTicket } from "./ticket.js";
import { latestRelease, fetchAsset } from "./releases.js";
import { form } from "./form.js";

const MAX_BODY = 4096;

const SECURITY = {
  "content-security-policy":
    "default-src 'none'; img-src 'self' data:; font-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; " +
    "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "x-robots-tag": "noindex, nofollow",
  "permissions-policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  "strict-transport-security": "max-age=31536000",
};

function withSecurity(res, extra = {}) {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY)) h.set(k, v);
  for (const [k, v] of Object.entries(extra)) h.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

function json(status, body) {
  return withSecurity(new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  }));
}

// A small page for a browser that lands on a dead /download link. Words are DRAFTS for Jon.
function deadLinkPage(status) {
  const html = '<!doctype html><meta charset="utf-8"><meta name="robots" content="noindex,nofollow">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1"><title>ReframeX</title>' +
    '<body style="margin:0;background:#0c0c0c;color:#d6d6d6;font:15px/1.5 -apple-system,system-ui,sans-serif;' +
    'display:flex;min-height:100vh;align-items:center;justify-content:center;text-align:center">' +
    '<p>This download link has expired.<br><a href="/" style="color:#ffa60c">Enter your Token Key again</a></p>';
  return withSecurity(new Response(html, {
    status,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
  }));
}

function now() {
  return Math.floor(Date.now() / 1000);
}

function configured(env) {
  return /^04[0-9a-fA-F]{128}$/.test(env.KEY_PUBLIC_HEX || "") &&
    typeof env.DOWNLOAD_SECRET === "string" && env.DOWNLOAD_SECRET.length >= 32 &&
    typeof env.GITHUB_TOKEN === "string" && env.GITHUB_TOKEN.length > 0 &&
    /^[\w.-]+\/[\w.-]+$/.test(env.RELEASE_REPO || "");
}

async function limited(binding, request) {
  if (!binding || typeof binding.limit !== "function") return false; // no binding (unit tests): no limit
  const ip = request.headers.get("cf-connecting-ip") || "local";
  try {
    const { success } = await binding.limit({ key: ip });
    return !success;
  } catch {
    return false; // the limiter failing must not lock everyone out
  }
}

async function readJsonBody(request) {
  const type = request.headers.get("content-type") || "";
  if (!type.toLowerCase().startsWith("application/json")) return null;
  const len = Number(request.headers.get("content-length") || 0);
  if (len > MAX_BODY) return null;
  let text;
  try {
    text = await request.text();
  } catch {
    return null;
  }
  if (text.length > MAX_BODY) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

async function goodKey(body, env, t) {
  if (!body || typeof body.key !== "string" || !body.key.trim()) return { status: 400 };
  const key = await readKey(body.key, env.KEY_PUBLIC_HEX);
  if (!keyIsUsable(key, t, env)) return { status: 403 };
  return { key };
}

// ── Gatekeeper keys (M274) ─────────────────────────────────────────────────────────────────────────────────
// The key is checked by Jon's gatekeeper exactly the way Lazy's download page does it (the "page path": version
// "0", build 0, no device_id, so no Mac is claimed: the seat belongs to the Mac that runs Premiere). The gatekeeper
// also streams the .pkg: its /download/<token> link is good for 7 days and dies at once if the key is revoked.
const GATEKEEPER = "https://alpha.vectordrift.io";
const GK_ORIGINS = /^https:\/\/(alpha\.vectordrift\.io|[a-z0-9-]+\.alpha-tracker-gatekeeper\.pages\.dev)$/;

// The gatekeeper's own normalise() (src/lib.js): upper case, drop whitespace - and _, I/L -> 1, O -> 0.
export function gkNormalise(raw) {
  return String(raw).toUpperCase().replace(/[\s\-_]/g, "").replace(/[IL]/g, "1").replace(/O/g, "0").slice(0, 128);
}
export function isGatekeeperKey(raw) {
  return /^[0-9A-Z]{28}$/.test(gkNormalise(raw));
}

async function gatekeeperCheck(rawKey, env) {
  const base = (env.GATEKEEPER_URL || GATEKEEPER).replace(/\/+$/, "");
  if (!GK_ORIGINS.test(base)) return json(503, { error: "not configured" });
  let r, j = null;
  try {
    r = await fetch(base + "/check", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ key: gkNormalise(rawKey), version: "0", build: 0, platform: "darwin-arm64",
                             product: "reframex" }),
      signal: AbortSignal.timeout(10000),
    });
    j = await r.json().catch(() => null);
  } catch {
    return json(503, { error: "gatekeeper unavailable" });
  }
  if (r.status === 403) return json(403, { error: j && j.error === "expired" ? "expired" : "not authorised" });
  if (r.status === 429) return json(429, { error: "slow down" });
  if (r.status === 400) return json(400, { error: "bad request" });
  if (!r.ok || !j || typeof j !== "object") return json(503, { error: "gatekeeper unavailable" });
  const who = { tester: typeof j.tester === "string" ? j.tester.slice(0, 80) : null,
                label: typeof j.label === "string" ? j.label.slice(0, 80) : null,
                until: Number.isSafeInteger(j.expires) ? j.expires : null };
  if (typeof j.url !== "string") return json(503, { error: "no build", ...who });
  let u;
  try { u = new URL(j.url); } catch { return json(503, { error: "gatekeeper unavailable" }); }
  if (!GK_ORIGINS.test(u.origin) || !u.pathname.startsWith("/download/")) return json(503, { error: "gatekeeper unavailable" });
  const tok = u.pathname.slice("/download/".length);
  if (!GK_TOKEN.test(tok) || u.search) return json(503, { error: "gatekeeper unavailable" });
  // M366: the tester downloads from this site, so the gatekeeper's address never shows in their browser
  // `url` is always the .pkg; a build that also has a .dmg offers it as `installer`, and the page serves that instead
  const dmg = !!j.installer && j.installer.url === `${u.origin}${u.pathname}?a=dmg`;
  return json(200, { ok: true, url: `/download/gk/${tok}${dmg ? "?a=dmg" : ""}`, version: typeof j.latest === "string" ? j.latest : null,
                     build: Number.isSafeInteger(j.build) ? j.build : null, ...who });
}

const GK_TOKEN = /^[A-Za-z0-9_-]{16,64}$/;

// GET /download/gk/<token>[?a=dmg]: the gatekeeper's own download (its token, its revocation check, its rate limits),
// streamed through this site. The file name loses any "alpha" (M366: testers never read the word).
export async function gkDownload(request, env, tok) {
  if (request.method !== "GET" && request.method !== "HEAD") return json(405, { error: "method not allowed" });
  const variant = new URL(request.url).searchParams.get("a");
  if (!GK_TOKEN.test(tok) || (variant !== null && variant !== "dmg")) return json(404, { error: "not found" });
  if (await limited(env.DOWNLOAD_LIMIT, request)) return json(429, { error: "slow down" });
  const base = (env.GATEKEEPER_URL || GATEKEEPER).replace(/\/+$/, "");
  if (!GK_ORIGINS.test(base)) return json(503, { error: "not configured" });
  let r;
  try { r = await fetch(`${base}/download/${tok}${variant ? "?a=dmg" : ""}`, { method: "GET" }); }
  catch { return json(503, { error: "gatekeeper unavailable" }); }
  if (!r.ok || !r.body) return json(r.status === 404 || r.status === 403 || r.status === 410 ? r.status : 503,
                                     { error: r.status === 429 ? "slow down" : "link expired or not valid" });
  const m = /filename="?([^";]+)"?/i.exec(r.headers.get("content-disposition") || "");
  const name = cleanName(m ? m[1] : "", variant || "pkg");
  const h = new Headers({ "content-type": r.headers.get("content-type") || "application/octet-stream",
                          "content-disposition": `attachment; filename="${name}"`, "cache-control": "no-store" });
  const len = r.headers.get("content-length");
  if (len) h.set("content-length", len);
  return new Response(request.method === "HEAD" ? null : r.body, { status: 200, headers: h });
}
export function cleanName(n, ext = "pkg") {
  const s = String(n).replace(/[^\w.\- ]/g, "").replace(/[ ._-]*alpha[0-9]*/gi, "").replace(/^[ ._-]+/, "");
  return s.toLowerCase().endsWith("." + ext) && s.length > 4 ? s : "ReframeX." + ext;
}

// M496: /link/* goes to the reframex-link Worker through the LINK service binding. Nothing is read or logged here.
export async function link(request, env) {
  if (!env.LINK || typeof env.LINK.fetch !== "function") return json(503, { error: "not configured" });
  let res;
  try { res = await env.LINK.fetch(request); } catch { return json(503, { error: "unavailable" }); }
  return withSecurity(res);
}

async function release(env) {
  try {
    return await latestRelease(env);
  } catch {
    return null;
  }
}

export async function check(request, env, t = now()) {
  if (request.method !== "POST") return json(405, { error: "method not allowed" });
  if (await limited(env.CHECK_LIMIT, request)) return json(429, { error: "slow down" });
  const body = await readJsonBody(request);
  // Jon 2026-12-05 (M274): Lazy-style keys XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX live on his gatekeeper.
  if (body && typeof body.key === "string" && isGatekeeperKey(body.key)) return gatekeeperCheck(body.key, env);
  if (!configured(env)) return json(503, { error: "not configured" });
  const g = await goodKey(body, env, t);
  if (g.status === 400) return json(400, { error: "bad request" });
  if (g.status === 403) return json(403, { error: "not authorised" });
  const rel = await release(env);
  if (!rel) return json(503, { error: "no build" });
  const ticket = await makeTicket(env.DOWNLOAD_SECRET, g.key.k, t, { t: rel.tag, a: rel.manifest.asset });
  return json(200, { ok: true, url: "/download/" + ticket, version: rel.manifest.version, build: rel.manifest.build,
                     until: g.key.e });
}

// The installed plug-in asks this (main's update-contract.md). Same key rules as /check.
export async function update(request, env, t = now()) {
  if (request.method !== "POST") return json(405, { error: "method not allowed" });
  if (await limited(env.UPDATE_LIMIT, request)) return json(429, { error: "slow down" });
  if (!configured(env)) return json(503, { error: "not configured" });
  const body = await readJsonBody(request);
  const g = await goodKey(body, env, t);
  if (g.status === 400 || !Number.isSafeInteger(body.build) || body.build < 0) return json(400, { error: "bad request" });
  if (g.status === 403) return json(403, { error: "not authorised" });
  const rel = await release(env);
  if (!rel || rel.manifest.build <= body.build) return json(200, { latest: null });
  const m = rel.manifest;
  const ticket = await makeTicket(env.DOWNLOAD_SECRET, g.key.k, t, { t: rel.tag, a: m.asset });
  return json(200, { latest: m.version, build: m.build, notes: m.notes, url: "/download/" + ticket, sha256: m.sha256 });
}

export async function download(request, env, ticket, t = now()) {
  if (request.method !== "GET") return json(405, { error: "method not allowed" });
  if (await limited(env.DOWNLOAD_LIMIT, request)) return deadLinkPage(429);
  if (!configured(env)) return deadLinkPage(503);
  const tk = await readTicket(env.DOWNLOAD_SECRET, ticket, t);
  // REVOKED is checked again here, so revoking a key also kills a link already handed out.
  if (!tk || !keyIsUsable({ k: tk.k, e: Number.MAX_SAFE_INTEGER }, t, env)) return deadLinkPage(403);
  let up;
  try {
    up = await fetchAsset(env, tk.t, tk.a);
  } catch {
    up = null;
  }
  if (!up) return json(502, { error: "download unavailable" });
  const h = {
    "content-type": "application/octet-stream",
    "content-disposition": `attachment; filename="${tk.a}"`,
    "cache-control": "no-store",
  };
  const len = up.headers.get("content-length");
  if (len) h["content-length"] = len;
  return withSecurity(new Response(up.body, { status: 200, headers: h }));
}

// The version line under the key box ("v0.2.1 · Apple Silicon Mac · …") follows the newest release by itself, like
// Lazy Editor Helper's page: the Worker writes it into the page as it serves it (the release lookup is cached 60 s).
// No release, no token, or GitHub down: the line simply goes without a version. The page never fails over it.
async function withVersion(res, env) {
  if (typeof HTMLRewriter === "undefined" || !env.GITHUB_TOKEN || !env.RELEASE_REPO) return res;
  let v = null;
  try {
    const rel = await latestRelease(env);
    v = rel && rel.manifest && rel.manifest.version;
  } catch {
    v = null;
  }
  if (typeof v !== "string" || !/^[0-9A-Za-z.+-]{1,32}$/.test(v)) return res;
  v = String(v).replace(/-.*$/, "");   // M366: testers see "v0.1.0", never a pre-release suffix
  return new HTMLRewriter().on("#ver", { element(e) { e.setInnerContent(`v${v} \u00b7 `); } }).transform(res);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/check") return check(request, env);
    if (url.pathname === "/update") return update(request, env);
    if (url.pathname.startsWith("/link/")) return link(request, env);
    if (url.pathname === "/form/open" || url.pathname === "/form/send") return form(request, env, url.pathname.slice(6), { json, limited });
    if (url.pathname.startsWith("/download/gk/")) return gkDownload(request, env, url.pathname.slice("/download/gk/".length));
    if (url.pathname.startsWith("/download/")) return download(request, env, url.pathname.slice("/download/".length));
    if (request.method !== "GET" && request.method !== "HEAD") return json(405, { error: "method not allowed" });
    if (!env.ASSETS) return json(404, { error: "not found" });
    let res = await env.ASSETS.fetch(request);
    const isHtml = (res.headers.get("content-type") || "").includes("text/html");
    if (isHtml) res = await withVersion(res, env);
    return withSecurity(res, isHtml ? { "cache-control": "no-store" } : {});
  },
};

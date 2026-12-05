// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// The builds, read from the PRIVATE repo RELEASE_REPO (jonsimo/alpha-tracker-releases, shared with Lazy Editor
// Helper's leh- builds) with the read-only GITHUB_TOKEN.
//
// Layout (one GitHub release per build, not a draft, not a pre-release):
//   tag      rfx-v<version>-b<build>           e.g. rfx-v0.1.0-b26120601
//   assets   ReframeX-alpha-<version>.pkg      the one notarized installer everyone gets
//            manifest.json                     made by scripts/make-manifest.mjs from the .pkg:
//            {"product":"jsi360reframe","channel":"alpha","version":"0.1.0","build":26120601,
//             "asset":"ReframeX-alpha-0.1.0.pkg","sha256":"<64 hex of the .pkg>","notes":"…"}
//
// The newest build = the rfx- release with the highest build number. GitHub's "Latest" is NEVER used: in this repo it
// can be a Lazy build. Pre-releases and drafts are never served. RELEASE_TAG (an rfx- tag) pins one build: rollback.
// The manifest is cached for 60 s per Worker location, so a burst of checks costs one GitHub call.

const DEFAULT_API = "https://api.github.com";
const ASSET_NAME = /^[\w.-]{1,120}\.pkg$/;
const TAG = /^rfx-v(\d+\.\d+\.\d+)-b(\d{1,15})$/;     // rfx-v<version>-b<build>
export const tagBuild = (tag) => { const m = TAG.exec(tag || ""); return m ? Number(m[2]) : null; };
const servable = (r) => !!r && !r.draft && !r.prerelease && typeof r.tag_name === "string" &&
  tagBuild(r.tag_name) !== null && Array.isArray(r.assets);
const CACHE_SECONDS = 60;

function gh(env) {
  return {
    authorization: "Bearer " + env.GITHUB_TOKEN,
    "user-agent": "reframex-download",
    "x-github-api-version": "2022-11-28",
  };
}
const api = (env) => (env.GITHUB_API || DEFAULT_API).replace(/\/+$/, "");

// One release by tag (only an rfx- tag, never a draft or pre-release), or null.
async function releaseByTag(env, tag) {
  if (tagBuild(tag) === null) return null;
  const r = await fetch(`${api(env)}/repos/${env.RELEASE_REPO}/releases/tags/${encodeURIComponent(tag)}`, {
    headers: { ...gh(env), accept: "application/vnd.github+json" },
  });
  if (!r.ok) return null;
  const info = await r.json();
  return servable(info) ? info : null;
}

// The rfx- release with the highest build number (reads up to 300 releases, newest first), or null.
async function newestRfx(env) {
  let best = null;
  for (let page = 1; page <= 3; page++) {
    const r = await fetch(`${api(env)}/repos/${env.RELEASE_REPO}/releases?per_page=100&page=${page}`, {
      headers: { ...gh(env), accept: "application/vnd.github+json" },
    });
    if (!r.ok) return best;
    const list = await r.json();
    if (!Array.isArray(list)) return best;
    for (const rel of list) if (servable(rel) && (!best || tagBuild(rel.tag_name) > tagBuild(best.tag_name))) best = rel;
    if (list.length < 100) break;
  }
  return best;
}

// GitHub answers an asset's API URL with a 302 to a short-lived signed storage URL. Follow it by hand so the token is
// never sent to the storage host.
async function assetBody(env, asset) {
  let res = await fetch(asset.url, { headers: { ...gh(env), accept: "application/octet-stream" }, redirect: "manual" });
  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get("location");
    if (!loc) return null;
    res = await fetch(loc, { headers: { "user-agent": "reframex-download" } });
  }
  return res.ok && res.body ? res : null;
}

export function validManifest(m, assetNames) {
  return !!m && m.product === "jsi360reframe" && m.channel === "alpha" &&
    typeof m.version === "string" && m.version.length > 0 && m.version.length <= 32 &&
    Number.isSafeInteger(m.build) && m.build > 0 &&
    typeof m.asset === "string" && ASSET_NAME.test(m.asset) && assetNames.includes(m.asset) &&
    typeof m.sha256 === "string" && /^[0-9a-f]{64}$/.test(m.sha256) &&
    (m.notes === undefined || (typeof m.notes === "string" && m.notes.length <= 4000));
}

async function readLatest(env) {
  const info = env.RELEASE_TAG ? await releaseByTag(env, env.RELEASE_TAG) : await newestRfx(env);
  if (!info) return null;
  const mf = info.assets.find((a) => a && a.name === "manifest.json");
  if (!mf) return null;
  const body = await assetBody(env, mf);
  if (!body) return null;
  let m;
  try {
    m = JSON.parse(await body.text());
  } catch {
    return null;
  }
  if (!validManifest(m, info.assets.map((a) => a && a.name))) return null;
  if (m.build !== tagBuild(info.tag_name)) return null;   // the tag and the manifest must agree on the build
  return { tag: info.tag_name, manifest: { ...m, notes: m.notes || "" } };
}

// {tag, manifest} for the newest build, or null when nothing (valid) is published.
export async function latestRelease(env) {
  const cache = typeof caches !== "undefined" ? caches.default : null;
  const key = new Request(`https://cache.invalid/reframex-latest/${env.RELEASE_REPO}/${env.RELEASE_TAG || "latest"}`);
  if (cache) {
    const hit = await cache.match(key).catch(() => null);
    if (hit) return hit.json();
  }
  const out = await readLatest(env);
  if (out && cache) {
    const res = new Response(JSON.stringify(out), { headers: { "cache-control": `max-age=${CACHE_SECONDS}` } });
    await cache.put(key, res).catch(() => {});
  }
  return out;
}

// The .pkg of release `tag` named `name` (both come from a signed ticket), streamed. null when it isn't there.
export async function fetchAsset(env, tag, name) {
  if (typeof tag !== "string" || !tag || typeof name !== "string" || !ASSET_NAME.test(name)) return null;
  const info = await releaseByTag(env, tag);
  if (!info) return null;
  const asset = info.assets.find((a) => a && a.name === name);
  if (!asset || !asset.url) return null;
  return assetBody(env, asset);
}

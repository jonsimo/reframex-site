// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Run before every deploy, from worker/:   node scripts/predeploy-check.mjs && npx wrangler@4.123.0 deploy
// Refuses (exit 1) when wrangler.toml still has a placeholder, an id that looks wrong, or a test-only setting.
// It prints only PASS/FAIL lines and never prints the values themselves.
import { readFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";

const fails = [], warns = [];
const fail = (m) => fails.push(m), warn = (m) => warns.push(m);

if (!existsSync("wrangler.toml")) {
  console.log("FAIL wrangler.toml is missing. Copy wrangler.toml.example to wrangler.toml and fill it in.");
  process.exit(1);
}
const t = readFileSync("wrangler.toml", "utf8");
const val = (name) => {
  const m = t.match(new RegExp(`^\\s*${name}\\s*=\\s*"([^"]*)"`, "m"));
  return m ? m[1] : null;
};

if (/<[^>\n]*>/.test(t.replace(/^\s*#.*$/gm, ""))) fail("a <placeholder> is still in wrangler.toml");
if (val("name") !== "reframex-download") fail('name must be "reframex-download"');
if (!/^[0-9a-f]{32}$/.test(val("account_id") || "")) fail("account_id is not 32 lowercase hex characters");
if (!/pattern\s*=\s*"reframex\.jonsimo\.com"\s*,\s*custom_domain\s*=\s*true/.test(t)) fail("the custom domain route is missing");
if (!/\[observability\][^[]*enabled\s*=\s*false/.test(t)) fail("observability must stay off (no request logs)");
if (!/run_worker_first\s*=\s*true/.test(t)) fail("run_worker_first must be true (security headers on every page)");
const cd = val("compatibility_date") || "";
if (!(cd && cd <= "2026-08-01")) fail("compatibility_date must be 2026-08-01 or earlier (Jon's wrangler 4.123.0)");
if (/^\s*GITHUB_API\s*=/m.test(t)) fail("GITHUB_API is a test-only setting; remove it");
if (/^\s*FORM_DATA\s*=/m.test(t)) fail("FORM_DATA is a test-only setting; remove it");
if (/^\s*(DOWNLOAD_SECRET|GITHUB_TOKEN)\s*=/m.test(t)) fail("a secret is written in wrangler.toml; it must be set with `wrangler secret put` only");

const pub = val("KEY_PUBLIC_HEX");
if (pub === "") warn("KEY_PUBLIC_HEX is empty: the page deploys, but every key is answered 'not configured' (OK before Monday)");
else if (!/^04[0-9a-fA-F]{128}$/.test(pub || "")) fail("KEY_PUBLIC_HEX is not 130 hex characters starting 04");
if (val("RELEASE_REPO") !== "jonsimo/alpha-tracker-releases") fail('RELEASE_REPO must be "jonsimo/alpha-tracker-releases" (M217)');
if (val("RELEASE_TAG") && !/^rfx-v\d+\.\d+\.\d+-b\d+$/.test(val("RELEASE_TAG"))) fail("RELEASE_TAG must be an rfx-v<x.y.z>-b<build> tag, or empty");
else if (val("RELEASE_TAG")) warn("RELEASE_TAG pins one build; newer rfx- builds are NOT served while it is set");
if (/^\s*(RELEASE_ASSET|RELEASE_VERSION)\s*=/m.test(t)) fail("RELEASE_ASSET / RELEASE_VERSION are gone: manifest.json in the release says both now");
for (const n of ["CHECK_LIMIT", "DOWNLOAD_LIMIT", "UPDATE_LIMIT", "FORM_LIMIT"]) if (!t.includes(`name = "${n}"`)) fail(`the ${n} rate limit is missing`);
const spaces = (s) => [...s.matchAll(/^\s*namespace_id\s*=\s*"(\d+)"/gm)].map((m) => m[1]);
const ids = [...spaces(t), ...spaces(readFileSync("../link-worker/wrangler.toml.example", "utf8"))];
if (new Set(ids).size !== ids.length) fail("two rate limits share a namespace_id (link-worker's count too): they would use up each other's allowance");
for (const id of (val("REVOKED") || "").split(/[\s,]+/).filter(Boolean))
  if (!/^[0-9A-HJKMNP-TV-Z]{16}$/i.test(id)) fail("REVOKED has an entry that is not a 16-character key id");
const be = Number(val("BUILD_ENDS") || "0");
if (be > 0 && be * 1000 < Date.now()) warn("BUILD_ENDS is in the past: nobody can download");

try { // wrangler.toml must never be committed (it holds the account id)
  const tracked = execFileSync("git", ["ls-files", "--error-unmatch", "wrangler.toml"], { stdio: ["ignore", "pipe", "ignore"] });
  if (tracked.length) fail("wrangler.toml is tracked by git; it must stay gitignored");
} catch { /* not tracked, or no git: fine */ }

for (const w of warns) console.log("WARN " + w);
for (const f of fails) console.log("FAIL " + f);
console.log(fails.length ? `predeploy-check: ${fails.length} problem(s). Not deploying.` : "predeploy-check: PASS");
process.exit(fails.length ? 1 : 0);

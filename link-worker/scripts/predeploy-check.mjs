// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Run before every deploy, from link-worker/:   node scripts/predeploy-check.mjs && npx wrangler deploy
// Refuses (exit 1) on a placeholder, a secret written into wrangler.toml, or a setting that must not ship. Prints only
// PASS/FAIL lines, never the values.
import { readFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";

const fails = [], warns = [];
if (!existsSync("wrangler.toml")) { console.log("FAIL wrangler.toml is missing. Run: node scripts/make-wrangler-toml.mjs"); process.exit(1); }
const t = readFileSync("wrangler.toml", "utf8");
const val = (name) => { const m = t.match(new RegExp(`^\\s*${name}\\s*=\\s*"([^"]*)"`, "m")); return m ? m[1] : null; };
if (/<[^>\n]*>/.test(t.replace(/^\s*#.*$/gm, ""))) fails.push("a <placeholder> is still in wrangler.toml");
if (val("name") !== "reframex-link") fails.push('name must be "reframex-link"');
const acc = val("account_id");
if (acc !== null && !/^[0-9a-f]{32}$/.test(acc)) fails.push("account_id is not 32 lowercase hex characters");
if (!/workers_dev\s*=\s*false/.test(t)) fails.push("workers_dev must be false (no public address)");
if (/^\s*\[\[routes\]\]|^\s*routes\s*=/m.test(t)) fails.push("this Worker must have no route: only the service binding reaches it");
if (!/\[observability\][^[]*enabled\s*=\s*false/.test(t)) fails.push("observability must stay off (no request logs)");
if (!(val("compatibility_date") && val("compatibility_date") <= "2026-08-01")) fails.push("compatibility_date must be 2026-08-01 or earlier (Jon's wrangler 4.123.0)");
if (!["production", "staging"].includes(val("ACME_ENV"))) fails.push('ACME_ENV must be "production" or "staging"');
else if (val("ACME_ENV") === "staging") warns.push("ACME_ENV is staging: certificates are NOT trusted by phones (dry run only)");
const host = /^(?=.{4,100}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;
for (const n of ["LINK_BASE", "ACME_BASE"]) if (!host.test(val(n) || "")) fails.push(`${n} must be a lower-case domain name`);
if (val("LINK_BASE") && val("LINK_BASE") === val("ACME_BASE")) fails.push("LINK_BASE and ACME_BASE must differ");
if (val("GATEKEEPER_URL") && !/^https:\/\/(alpha\.vectordrift\.io|[a-z0-9-]+\.alpha-tracker-gatekeeper\.pages\.dev)$/.test(val("GATEKEEPER_URL"))) fails.push("GATEKEEPER_URL is not one of Jon's gatekeeper addresses");
if (/^\s*(CF_DNS_TOKEN|CF_ZONE_ID|ACME_ACCOUNT_KEY|UID_HMAC_SECRET)\s*=/m.test(t)) fails.push("a secret is written in wrangler.toml; set it with `wrangler secret put` only");
if (!t.includes('name = "LINK_LIMIT"')) fails.push("the LINK_LIMIT rate limit is missing");
if (!/binding\s*=\s*"LINK_KV"/.test(t)) fails.push("the LINK_KV binding is missing");
try {
  const tracked = execFileSync("git", ["ls-files", "--error-unmatch", "wrangler.toml"], { stdio: ["ignore", "pipe", "ignore"] });
  if (tracked.length) fails.push("wrangler.toml is tracked by git; it must stay gitignored");
} catch { /* not tracked, or no git: fine */ }
for (const w of warns) console.log("WARN " + w);
for (const f of fails) console.log("FAIL " + f);
console.log(fails.length ? `predeploy-check: ${fails.length} problem(s). Not deploying.` : "predeploy-check: PASS");
process.exit(fails.length ? 1 : 0);

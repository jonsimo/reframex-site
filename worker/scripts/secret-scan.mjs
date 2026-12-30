// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Run before every push (the repo is PUBLIC), from the repo root:   node worker/scripts/secret-scan.mjs
// Scans every file git would publish for things that must never be public. Prints file names only, never matches.
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";

const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], { encoding: "utf8" })
  .split("\n").filter(Boolean);
const rules = [
  ["a 32-hex id (account / KV / namespace id)", /\b[0-9a-f]{32}\b/],
  ["a GitHub token", /\b(ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}/],
  ["a private key block", /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
  ["a home folder path", /\/Users\/[A-Za-z]|\/home\/[a-z]+\//],
  ["a real JSIKEY2 key", /JSIKEY2\.[A-Za-z0-9_-]{40,}\.[A-Za-z0-9_-]{40,}/],
  ["a Cloudflare API token", /\b[A-Za-z0-9_-]{40}\b(?=.*(CLOUDFLARE|CF_API))/],
  ["a Google Form's id or link", /1FAIpQLS[\w-]{30,}|forms\/d\/(e\/)?[\w-]{40,}|forms\.gle\/\w/],
];
const blockedNames = [/^worker\/wrangler\.toml$/, /\.dev\.vars$/, /(^|\/)\.env/, /\.pem$/, /\.p8$/, /\.key$/];
let bad = 0;
for (const f of files) {
  if (blockedNames.some((r) => r.test(f))) { console.log(`FAIL ${f}: this file must never be committed`); bad++; continue; }
  if (/\.(png|jpg|jpeg|woff2?|ico)$/i.test(f)) continue;
  const text = readFileSync(f, "utf8");
  if (f === "worker/src/form-data.js" && !/^(\/\/.*\n)+export const DATA = "[A-Za-z0-9+/=]*";\n$/.test(text)) {
    console.log(`FAIL ${f}: the tester form must be locked (see form.js)`); bad++;
  }
  for (const [what, re] of rules) if (re.test(text)) { console.log(`FAIL ${f}: ${what}`); bad++; }
}
console.log(bad ? `secret-scan: ${bad} problem(s). Do not push.` : `secret-scan: PASS (${files.length} files)`);
process.exit(bad ? 1 : 0);

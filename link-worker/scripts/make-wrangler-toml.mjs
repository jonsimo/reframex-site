// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Run from link-worker/:   node scripts/make-wrangler-toml.mjs
// Writes wrangler.toml (gitignored) from wrangler.toml.example. The account id is copied from ../worker/wrangler.toml
// when that file exists on this Mac (same Cloudflare account); otherwise the line is dropped and wrangler uses the
// account it is logged in to. Prints no values.
import { readFileSync, writeFileSync, existsSync } from "node:fs";

let t = readFileSync("wrangler.toml.example", "utf8");
let acc = "";
if (existsSync("../worker/wrangler.toml")) {
  const m = readFileSync("../worker/wrangler.toml", "utf8").match(/^\s*account_id\s*=\s*"([0-9a-f]{32})"/m);
  if (m) acc = m[1];
}
if (acc) t = t.replace("<ACCOUNT_ID>", acc);
else t = t.replace(/^account_id\s*=.*\n/m, "");
writeFileSync("wrangler.toml", t);
console.log(acc ? "wrangler.toml written (account id copied from ../worker/wrangler.toml)." : "wrangler.toml written (no account id: wrangler uses the account you are logged in to).");

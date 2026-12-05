// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// CI only (.github/workflows/deploy.yml): writes worker/wrangler.toml from wrangler.toml.example, with the account id
// from a repo secret and the optional settings from repo variables. Prints no values. Sets the step output
// ready=yes only when the Cloudflare secrets exist, so pushes before setup run the tests and skip the deploy.
import { readFileSync, writeFileSync, appendFileSync } from "node:fs";

const out = (k, v) => process.env.GITHUB_OUTPUT && appendFileSync(process.env.GITHUB_OUTPUT, `${k}=${v}\n`);
const acc = process.env.ACCOUNT_ID || "";
if (!/^[0-9a-f]{32}$/.test(acc) || process.env.HAS_TOKEN !== "true") {
  console.log("Cloudflare secrets (CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID) not set on the repo: skipping the deploy.");
  out("ready", "no");
  process.exit(0);
}
let t = readFileSync("wrangler.toml.example", "utf8");
const setVar = (name, value) => { t = t.replace(new RegExp(`^(${name}\\s*=\\s*)"[^"]*"`, "m"), `$1${JSON.stringify(value)}`); };
t = t.replace("<ACCOUNT_ID>", acc);
setVar("KEY_PUBLIC_HEX", process.env.KEY_PUBLIC_HEX || "");
setVar("REVOKED", process.env.REVOKED || "");
setVar("BUILD_ENDS", process.env.BUILD_ENDS || "0");
setVar("RELEASE_TAG", process.env.RELEASE_TAG || "");
setVar("GATEKEEPER_URL", process.env.GATEKEEPER_URL || "");
writeFileSync("wrangler.toml", t);
console.log("wrangler.toml written from the example (values not printed).");
out("ready", "yes");

// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Makes manifest.json beside a notarized .pkg, for its GitHub release in jonsimo/alpha-tracker-releases (tag rfx-…).
//   node scripts/make-manifest.mjs <path to .pkg> <version> <build> "<notes>"
// Prints the two lines that publish it (Jon runs them). The site and the plug-in's updater both read this file.
import { createHash } from "node:crypto";
import { createReadStream, writeFileSync, statSync } from "node:fs";
import { basename, dirname, join } from "node:path";

const [pkg, version, buildText, notes = ""] = process.argv.slice(2);
const build = Number(buildText);
if (!pkg || !/\.pkg$/.test(pkg) || !/^\d+\.\d+\.\d+$/.test(version || "") || !Number.isSafeInteger(build) || build <= 0) {
  console.log('usage: node scripts/make-manifest.mjs <path to .pkg> <version x.y.z> <build> "<notes>"');
  console.log('  the version shows on the site as vX.Y.Z, e.g. 0.1.0');
  process.exit(1);
}
const asset = basename(pkg);
if (!/^[\w.-]{1,120}\.pkg$/.test(asset)) { console.log("The .pkg file name may use only letters, digits, . _ -"); process.exit(1); }
if (notes.length > 4000) { console.log("Notes are limited to 4000 characters."); process.exit(1); }
const h = createHash("sha256");
await new Promise((ok, bad) => createReadStream(pkg).on("data", (d) => h.update(d)).on("end", ok).on("error", bad));
const m = { product: "jsi360reframe", channel: "alpha", version, build, asset, sha256: h.digest("hex"), notes };
const out = join(dirname(pkg), "manifest.json");
writeFileSync(out, JSON.stringify(m, null, 2) + "\n");
console.log(`manifest.json written (${(statSync(pkg).size / 1e6).toFixed(1)} MB, sha256 ${m.sha256.slice(0, 12)}…)`);
console.log("Publish with:");
// --latest=false: the repo is shared with Lazy Editor Helper, so a ReframeX release must not take GitHub's "Latest".
console.log(`gh release create rfx-v${version}-b${build} "${pkg}" "${out}" --repo jonsimo/alpha-tracker-releases --title "ReframeX ${version} (build ${build})" --notes ${JSON.stringify(notes || "ReframeX alpha")} --latest=false`);

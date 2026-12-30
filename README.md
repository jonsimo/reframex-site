# reframex-site

The download page for the ReframeX alpha: **https://reframex.jonsimo.com**

A friend pastes their **Token Key** and gets the one notarized installer. The same key then goes into ReframeX
(Effect Controls › Settings › Token Key › input key here), which activates it on that Mac.

It works like Lazy Editor Helper's page (lazy.jonsimo.com): one Cloudflare Worker serves the page and the key check
from the same address.

```
site/                 the page: index.html (one file, no build), logo, og.jpg, favicon, Inter subset + OFL; form.html (the tester form)
worker/src/index.js   the Worker: page + POST /check + GET /download/<ticket>
worker/src/form.js    the tester form at /form: opens it for the code in the link, passes answers to Google Forms
worker/src/form-data.js its questions, locked with that code (empty = off). Never put a question or a form id in plain text here
worker/src/key.js     JSIKEY2 check (same rules as the activation Worker)
worker/src/ticket.js  15-minute signed download links
worker/src/releases.js the builds: newest rfx- release in jonsimo/alpha-tracker-releases (.pkg + manifest.json)
worker/scripts/       make-manifest (Jon's release step), predeploy-check, secret-scan, test-keys (test only)
worker/test/          unit tests (node --test test/) and end-to-end against wrangler dev (node test/e2e-dev.mjs)
```

## How the gate works
1. The page POSTs `{"key": "JSIKEY2…"}` to `/check` (never in a URL).
2. The Worker checks: signed by Jon's key (`KEY_PUBLIC_HEX`), product/channel right, not expired, the build not
   ended (`BUILD_ENDS`), not in `REVOKED`. Every refusal is the same `403 {"error":"not authorised"}`.
3. A good key gets `/download/<ticket>`: key id + expiry (15 min), HMAC-signed with the `DOWNLOAD_SECRET` secret.
4. `/download/<ticket>` re-checks `REVOKED`, then streams that build's `.pkg` from the PRIVATE repo `RELEASE_REPO`
   with the read-only `GITHUB_TOKEN` secret (it can read the whole shared repo, Lazy's builds included; the Worker
   only ever serves `rfx-` releases). The browser never sees the storage or the token.

## Publishing a build (Jon)
Releases live in Jon's PRIVATE repo `jonsimo/alpha-tracker-releases`, shared with Lazy Editor Helper (`leh-` tags).
ReframeX: one release per build, tag `rfx-v<x.y.z>-b<build>`, assets = the notarized `.pkg` + `manifest.json`.
From `worker/`: `node scripts/make-manifest.mjs <pkg> <x.y.z> <build> "<notes>"` writes the manifest (with the
.pkg's sha256) and prints the `gh release create … --latest=false` line. The Worker serves the non-pre-release `rfx-`
release with the highest build (never GitHub's "Latest", which may be a Lazy build); live within a minute. To roll
back, set `RELEASE_TAG` to an older `rfx-` tag and redeploy.

## Rules for this repo (it is public)
- `worker/wrangler.toml` holds the real account id and stays gitignored. Commit only `wrangler.toml.example`.
- Before every push: `node worker/scripts/secret-scan.mjs`. Before every deploy (in `worker/`):
  `node scripts/predeploy-check.mjs`.
- Secrets are set by Jon with `npx wrangler secret put …`, never written to a file.

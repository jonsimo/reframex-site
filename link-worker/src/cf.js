// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// The one thing this Worker asks Cloudflare for: a TXT record at <uid>.acme.jonsimo.com, and its removal.
// The token (CF_DNS_TOKEN) is limited to DNS edit on jonsimo.com and lives only as this Worker's secret.

const API = "https://api.cloudflare.com/client/v4";

async function call(env, method, path, body) {
  let r, j = null;
  try {
    r = await fetch(API + path, {
      method,
      headers: { authorization: "Bearer " + env.CF_DNS_TOKEN, "content-type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(10000),
    });
    j = await r.json().catch(() => null);
  } catch {
    throw new Error("dns unavailable");
  }
  if (!r.ok || !j || j.success !== true) throw new Error("dns refused");
  return j.result;
}

export async function addTxt(env, name, value) {
  const res = await call(env, "POST", `/zones/${env.CF_ZONE_ID}/dns_records`,
    { type: "TXT", name, content: value, ttl: 60, comment: "reframex-link ACME" });
  if (!res || typeof res.id !== "string") throw new Error("dns refused");
  return res.id;
}

export async function deleteTxt(env, id) {
  try { await call(env, "DELETE", `/zones/${env.CF_ZONE_ID}/dns_records/${encodeURIComponent(id)}`); } catch { /* the sweep retries */ }
}

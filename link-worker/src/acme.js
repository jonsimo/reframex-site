// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// A small ACME client (RFC 8555), written fresh for this Worker. No packages: WebCrypto only.
// ES256 account key (PKCS8 PEM, a Worker secret), DNS-01 only, one order per call chain. It keeps no state itself:
// the caller keeps the account's kid and each order's state in KV.

import { b64u, b64uText, fromB64, sha256 } from "./b64.js";

export const DIRECTORIES = {
  production: "https://acme-v02.api.letsencrypt.org/directory",
  staging: "https://acme-staging-v02.api.letsencrypt.org/directory",
};

export class AcmeError extends Error {
  constructor(message, status = 0, type = "") { super(message); this.status = status; this.type = type; }
}

export async function importAccountKey(pem) {
  const body = String(pem).replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  if (!body) throw new AcmeError("no account key");
  const key = await crypto.subtle.importKey("pkcs8", fromB64(body.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")),
    { name: "ECDSA", namedCurve: "P-256" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  const pub = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
  if (pub.crv !== "P-256" || pub.kty !== "EC") throw new AcmeError("account key must be P-256");
  const thumbprint = b64u(await sha256(JSON.stringify(pub)));   // RFC 7638: members in lexical order, no spaces
  return { key, jwk: pub, thumbprint };
}

export class Acme {
  // opts: { directoryUrl, account: from importAccountKey, kid (cached, or ""), fetchFn }
  constructor(opts) {
    this.directoryUrl = opts.directoryUrl;
    this.account = opts.account;
    this.kid = opts.kid || "";
    this.fetchFn = opts.fetchFn || ((...a) => fetch(...a));
    this.dir = null;
    this.nonce = null;
  }

  async _fetch(url, init) {
    try { return await this.fetchFn(url, { ...init, signal: AbortSignal.timeout(12000) }); }
    catch { throw new AcmeError("acme unavailable"); }
  }

  async directory() {
    if (this.dir) return this.dir;
    const r = await this._fetch(this.directoryUrl, { method: "GET" });
    if (!r.ok) throw new AcmeError("acme unavailable", r.status);
    this.dir = await r.json();
    return this.dir;
  }

  async _newNonce() {
    const d = await this.directory();
    const r = await this._fetch(d.newNonce, { method: "HEAD" });
    const n = r.headers.get("replay-nonce");
    if (!n) throw new AcmeError("acme unavailable", r.status);
    return n;
  }

  async _sign(url, payload, useJwk) {
    const nonce = this.nonce || await this._newNonce();
    this.nonce = null;
    const prot = { alg: "ES256", nonce, url };
    if (useJwk) prot.jwk = this.account.jwk; else prot.kid = this.kid;
    const p64 = b64uText(JSON.stringify(prot));
    const body64 = payload === null ? "" : b64uText(JSON.stringify(payload));
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.account.key,
      new TextEncoder().encode(p64 + "." + body64)));   // WebCrypto gives r||s, which is what JWS wants
    return JSON.stringify({ protected: p64, payload: body64, signature: b64u(sig) });
  }

  // POST (payload null = POST-as-GET). Returns { status, headers, json, text }. Retries once on badNonce.
  async post(url, payload, useJwk = false, accept = "application/json") {
    for (let attempt = 0; attempt < 2; attempt++) {
      const body = await this._sign(url, payload, useJwk);
      const r = await this._fetch(url, { method: "POST", headers: { "content-type": "application/jose+json", accept }, body });
      const n = r.headers.get("replay-nonce");
      if (n) this.nonce = n;
      const text = await r.text();
      let json = null;
      if (/json/.test(r.headers.get("content-type") || "")) { try { json = JSON.parse(text); } catch { json = null; } }
      if (!r.ok) {
        const type = json && typeof json.type === "string" ? json.type : "";
        if (type.endsWith(":badNonce") && attempt === 0) continue;
        throw new AcmeError(json && json.detail ? String(json.detail).slice(0, 200) : "acme refused", r.status, type);
      }
      return { status: r.status, headers: r.headers, json, text };
    }
    throw new AcmeError("acme refused");
  }

  // Returns the account's kid (the account URL). Pass the cached one to constructor to skip this.
  async ensureAccount() {
    if (this.kid) return this.kid;
    const d = await this.directory();
    const r = await this.post(d.newAccount, { termsOfServiceAgreed: true }, true);
    const loc = r.headers.get("location");
    if (!loc) throw new AcmeError("acme refused");
    this.kid = loc;
    return loc;
  }

  async newOrder(names) {
    const d = await this.directory();
    const r = await this.post(d.newOrder, { identifiers: names.map((value) => ({ type: "dns", value })) });
    const orderUrl = r.headers.get("location");
    if (!orderUrl || !r.json) throw new AcmeError("acme refused");
    return { orderUrl, order: r.json };
  }

  async getOrder(orderUrl) { return (await this.post(orderUrl, null)).json; }
  async getAuthz(url) { return (await this.post(url, null)).json; }
  async startChallenge(url) { await this.post(url, {}); }
  async finalize(url, csrDerBytes) { return (await this.post(url, { csr: b64u(csrDerBytes) })).json; }
  async certificate(url) { return (await this.post(url, null, false, "application/pem-certificate-chain")).text; }

  // The TXT value for a dns-01 challenge: base64url(sha256(token + "." + account thumbprint)).
  async dnsValue(token) { return b64u(await sha256(token + "." + this.account.thumbprint)); }
}

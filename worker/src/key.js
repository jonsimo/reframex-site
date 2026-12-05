// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// ReframeX alpha key check (JSIKEY2) for the download Worker.
//
// The format and the checks are main's (Claude outputs/alpha/for-site.md §2). readKey(), derToRaw(), b64urlDecode()
// and hexBytes() are copied from the activation Worker (services/activation-worker/src/activation.ts, branch
// alpha/tokens-pkg), which is our own code, so both Workers accept exactly the same keys.
//
//   JSIKEY2.<payload>.<signature>     both parts base64url, no padding
//   payload  = {"v":2,"p":"jsi360reframe","c":"alpha","k":<key id>,"n":<n>,"t":<name>,"i":<issued>,"e":<ends>}
//   signature = ECDSA P-256 / SHA-256 over the payload bytes, X9.62 DER (Apple's SecKey). WebCrypto wants raw r||s.
//
// This file never logs anything: not the key, not the name.

export const KEY_PREFIX = "JSIKEY2";
export const PRODUCT = "jsi360reframe";
export const CHANNEL = "alpha";
export const CODE16 = /^[0-9A-HJKMNP-TV-Z]{16}$/; // 0-9 A-Z without I L O U
const MAX_KEY_CHARS = 2048;

export function b64urlEncode(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(text) {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) return null;
  let t = text.replace(/-/g, "+").replace(/_/g, "/");
  while (t.length % 4) t += "=";
  try {
    const s = atob(t);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

export function hexBytes(hex) {
  if (typeof hex !== "string" || !/^([0-9a-fA-F]{2})+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

// raw r||s (64 bytes) -> DER. Only the test tools use this (to sign throwaway keys the way Apple's SecKey does).
export function rawToDer(raw) {
  const int = (v) => {
    let i = 0;
    while (i < v.length - 1 && v[i] === 0) i++;
    const body = Array.from(v.subarray(i));
    if (body[0] & 0x80) body.unshift(0);
    return [0x02, body.length, ...body];
  };
  const r = int(raw.subarray(0, 32));
  const s = int(raw.subarray(32, 64));
  return new Uint8Array([0x30, r.length + s.length, ...r, ...s]);
}

// DER -> raw r||s (64 bytes); null when it isn't a plain P-256 signature
export function derToRaw(der) {
  if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) return null;
  const out = new Uint8Array(64);
  let i = 2;
  for (let part = 0; part < 2; part++) {
    if (der[i] !== 0x02) return null;
    const len = der[i + 1];
    let v = der.subarray(i + 2, i + 2 + len);
    if (v.length !== len || len === 0) return null;
    while (v.length > 32 && v[0] === 0) v = v.subarray(1);
    if (v.length > 32) return null;
    out.set(v, part * 32 + (32 - v.length));
    i += 2 + len;
  }
  return i === der.length ? out : null;
}

// A good, signed ReframeX alpha key -> its payload object. Anything else -> null.
// Dates are NOT checked here; see keyIsUsable().
export async function readKey(text, publicHex) {
  if (typeof text !== "string" || text.length > MAX_KEY_CHARS) return null;
  const parts = text.trim().split(".");
  if (parts.length !== 3 || parts[0] !== KEY_PREFIX) return null;
  const payload = b64urlDecode(parts[1]);
  const sigDer = b64urlDecode(parts[2]);
  const pub = hexBytes(publicHex);
  if (!payload || !sigDer || !pub || pub.length !== 65) return null;
  const sig = derToRaw(sigDer);
  if (!sig) return null;
  let ok = false;
  try {
    const key = await crypto.subtle.importKey("raw", pub, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, sig, payload);
  } catch {
    return null;
  }
  if (!ok) return null;
  let o;
  try {
    o = JSON.parse(new TextDecoder().decode(payload));
  } catch {
    return null;
  }
  if (!o || o.v !== 2 || o.p !== PRODUCT || o.c !== CHANNEL || typeof o.k !== "string" || !CODE16.test(o.k) ||
      !Number.isSafeInteger(o.e) || !Number.isSafeInteger(o.i) || o.e <= o.i) return null;
  return o;
}

// The comma/space separated REVOKED var -> a Set of key ids.
export function revokedSet(text) {
  const out = new Set();
  for (const part of String(text || "").split(/[\s,]+/)) {
    const k = part.trim().toUpperCase();
    if (CODE16.test(k)) out.add(k);
  }
  return out;
}

// May this key download right now? (signed, not expired, build not ended, not revoked)
export function keyIsUsable(key, now, env) {
  if (!key) return false;
  if (now >= key.e) return false;
  const ends = Number(env.BUILD_ENDS || 0);
  if (ends > 0 && now >= ends) return false;
  if (revokedSet(env.REVOKED).has(key.k)) return false;
  return true;
}

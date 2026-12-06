// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Small encoders. No packages: WebCrypto and the platform's btoa/atob only.

export function b64u(bytes) {
  const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uText(text) {
  return b64u(new TextEncoder().encode(text));
}

export function fromB64(text) {
  const t = String(text).replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256(bytes) {
  const u = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", u));
}

export function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const B32 = "abcdefghijklmnopqrstuvwxyz234567";
// Lower-case RFC 4648 base32, no padding.
export function base32(bytes) {
  let bits = 0, acc = 0, out = "";
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32[(acc >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}

// PEM "CERTIFICATE REQUEST" -> DER bytes, or null when it is not one (size and shape only; Let's Encrypt checks the rest).
export function csrDer(pem) {
  if (typeof pem !== "string" || pem.length > 4096) return null;
  const m = /^-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END (?:NEW )?CERTIFICATE REQUEST-----\s*$/.exec(pem.trim());
  if (!m) return null;
  let der;
  try { der = fromB64(m[1].replace(/\s+/g, "").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")); } catch { return null; }
  if (der.length < 100 || der.length > 2048 || der[0] !== 0x30) return null;
  return der;
}

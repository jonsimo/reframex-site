// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// Download tickets: what /check hands the page after a good key, and what /download/<ticket> accepts.
//
//   ticket = base64url(JSON {"k": key id, "x": expiry, "t": release tag, "a": asset name})
//            + "." + base64url(HMAC-SHA256(DOWNLOAD_SECRET, part 1))
// The tag + asset are fixed when the link is made, so a build published a second later can't change what it serves.
//
// - Short-lived: TICKET_SECONDS (15 minutes). Long enough to click Download, short enough that a pasted link dies.
// - It carries the key id only, never the key or the name, so the link itself says nothing about the friend.
// - /download re-checks REVOKED with the key id, so revoking a key also kills a ticket already handed out.
// - Designed fresh for this repo (the gatekeeper's own code was not readable on this machine).

import { b64urlDecode, b64urlEncode, CODE16 } from "./key.js";

export const TICKET_SECONDS = 15 * 60;
const enc = new TextEncoder();

async function hmacKey(secret) {
  return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}

export async function makeTicket(secret, keyId, now, what = {}) {
  const body = b64urlEncode(enc.encode(JSON.stringify({ k: keyId, x: now + TICKET_SECONDS, t: what.t || "", a: what.a || "" })));
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(body)));
  return body + "." + b64urlEncode(mac);
}

// A ticket -> {k, t, a}, or null if it is forged, damaged or out of date.
export async function readTicket(secret, ticket, now) {
  if (typeof ticket !== "string" || ticket.length > 512) return null;
  const parts = ticket.split(".");
  if (parts.length !== 2) return null;
  const mac = b64urlDecode(parts[1]);
  if (!mac || mac.length !== 32) return null;
  let ok = false;
  try {
    ok = await crypto.subtle.verify("HMAC", await hmacKey(secret), mac, enc.encode(parts[0])); // constant-time compare
  } catch {
    return null;
  }
  if (!ok) return null;
  const raw = b64urlDecode(parts[0]);
  if (!raw) return null;
  let o;
  try {
    o = JSON.parse(new TextDecoder().decode(raw));
  } catch {
    return null;
  }
  if (!o || typeof o.k !== "string" || !CODE16.test(o.k) || !Number.isSafeInteger(o.x)) return null;
  if (typeof o.t !== "string" || typeof o.a !== "string") return null;
  if (now >= o.x || o.x > now + TICKET_SECONDS + 60) return null;
  return { k: o.k, t: o.t, a: o.a };
}

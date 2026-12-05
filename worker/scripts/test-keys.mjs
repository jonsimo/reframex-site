// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// TEST ONLY: a throwaway P-256 key and JSIKEY2 keys signed with it, made the way Jon's issuing tool makes them
// (DER signature over the exact payload bytes). Never Jon's real key. Nothing here is written to disk unless a test
// asks for it, and the private half never leaves the process.

import { b64urlEncode, rawToDer } from "../src/key.js";

const hex = (u8) => Array.from(u8, (b) => b.toString(16).padStart(2, "0")).join("");

export async function throwawayKey() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { privateKey: pair.privateKey, publicHex: hex(pub) };
}

let seq = 0;
export function keyId() {
  const A = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  seq++;
  let s = "";
  for (let i = 0; i < 16; i++) s += A[(seq * 7 + i * 13 + Math.floor(Math.random() * 32)) % 32];
  return s;
}

export async function issue(privateKey, fields = {}) {
  const t = Math.floor(Date.now() / 1000);
  const o = { v: 2, p: "jsi360reframe", c: "alpha", k: keyId(), n: 1, t: "Test Friend", i: t - 60, e: t + 7 * 86400, ...fields };
  const payload = new TextEncoder().encode(JSON.stringify(o));
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, privateKey, payload));
  return { text: `JSIKEY2.${b64urlEncode(payload)}.${b64urlEncode(rawToDer(raw))}`, k: o.k, o };
}

// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// The tester form at /form#<code>. The page (site/form.html) holds no questions: it asks here.
//   POST /form/open  {"code":"…"}                          200 {"form":{…}}, without where the answers go
//   POST /form/send  {"code","ref","answers","other"} 200 {"ok":true} once Google Forms has said it is saved
//   403 {"error":"code"} · 400 {"error":"bad request"} or {"error":"missing","id"} · 429 · 503 {"error":"not configured"}
//   502 {"error":"not saved"}: Google refused it · 504 {"error":"unsure"}: no answer in time, it may be saved. The page
//   keeps the answers and tries again with the same ref, so a double shows up as one ref twice.
// Answers go straight on to Jon's Google Form. Nothing is kept or logged here.
import { DATA } from "./form-data.js";

const MAX_BODY = 131072, TIMEOUT = 12000, SHORT = 300, LONG = 4000;
export const cleanCode = (c) => (typeof c === "string" ? c.toUpperCase().replace(/[^0-9A-Z]/g, "").slice(0, 64) : "");

const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
async function aesKey(code, use) {
  const raw = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("reframex-form-1:" + cleanCode(code)));
  return crypto.subtle.importKey("raw", raw, "AES-GCM", false, [use]);
}
export async function seal(form, code) {
  if (cleanCode(code).length < 16) throw new Error("the code must be random and at least 16 characters: the locked form is public");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(code, "encrypt"),
    new TextEncoder().encode(JSON.stringify(form)));
  return btoa(String.fromCharCode(...iv, ...new Uint8Array(ct)));
}
export async function unseal(data, code) {   // the form, or null for a wrong code
  if (cleanCode(code).length < 16) return null;
  try {
    const all = bytes(data);
    const pt = await crypto.subtle.decrypt({ name: "AES-GCM", iv: all.slice(0, 12) }, await aesKey(code, "decrypt"), all.slice(12));
    return JSON.parse(new TextDecoder().decode(pt));
  } catch {
    return null;
  }
}

const tidy = (v, max) => (typeof v === "string"
  ? v.replace(/\r\n?/g, "\n").replace(/[\u0000-\u0009\u000b-\u001f\u007f]/g, " ").trim().slice(0, max).trim() : "");

// Is this question on, given the answers? A question that is off is never sent on, whatever the page sent.
const on = (i, answers) => {
  const is = ([id, v]) => Object.hasOwn(answers, id) && answers[id] === v;
  return (!i.when || is(i.when)) && (!i.unless || !is(i.unless));
};

// The answers as Google Forms fields, checked against the form: [[field, value], …], or {missing: id} / {bad: id}.
export function fields(form, body) {
  const to = form.to.entries, out = [];
  const put = (key, v) => out.push(["entry." + to[key], v]);
  const answers = body.answers && typeof body.answers === "object" ? body.answers : {};
  const others = body.other && typeof body.other === "object" ? body.other : {};
  const own = (o, k) => (Object.hasOwn(o, k) ? o[k] : undefined);
  for (const step of form.steps) {
    for (const i of step.items) {
      if (!on(i, answers)) continue;
      const a = own(answers, i.id);
      if (i.type === "text" || i.type === "long") {
        const t = tidy(a, i.type === "long" ? LONG : SHORT);
        if (t) put(i.id, i.type === "text" ? t.replace(/\n+/g, " ") : t);
        else if (i.req) return { missing: i.id };
      } else if (i.type === "rate") {
        for (const r of i.rows) {
          const c = a && typeof a === "object" ? own(a, r) : undefined;
          if (c === undefined && !i.req) continue;
          if (c === undefined) return { missing: i.id };
          if (!i.cols.includes(c)) return { bad: i.id };
          put(`${i.id}/${r}`, c);
        }
      } else {
        const picked = [...new Set(i.type === "many" ? (Array.isArray(a) ? a : []) : a === undefined || a === "" ? [] : [a])];
        if (!picked.every((v) => i.opts.includes(v))) return { bad: i.id };
        const o = i.other ? tidy(own(others, i.id), SHORT).replace(/\n+/g, " ") : "";
        if (!picked.length && !o) { if (i.req) return { missing: i.id }; continue; }
        if (i.type !== "many" && picked.length && o) return { bad: i.id };
        for (const v of picked) put(i.id, v);
        if (o) { put(i.id, "__other_option__"); out.push([`entry.${to[i.id]}.other_option_response`, o]); }
      }
    }
  }
  put("ref", /^[0-9a-z]{6,20}$/.test(body.ref) ? body.ref : "none");
  return { list: out };
}

// Google answers a refused form with the form again, so "200" alone proves nothing: the thank-you text must be there
// and the form itself must not.
export function saved(status, html, mark) {
  return status === 200 && html.includes(mark) && !/<form\b/i.test(html);
}

async function run(what, body, env) {   // {status, body}
  const data = env.FORM_DATA || DATA;
  if (!data) return { status: 503, body: { error: "not configured" } };
  if (!body || typeof body !== "object") return { status: 400, body: { error: "bad request" } };
  const form = await unseal(data, body.code);
  if (!form) return { status: 403, body: { error: "code" } };
  if (what === "open") { const { to, ...open } = form; return { status: 200, body: { form: open } }; }
  if (!/^[\w-]{20,100}$/.test(form.to?.id || "") || !/^[\w-]{8,}$/.test(form.to.mark || "")) return { status: 503, body: { error: "not configured" } };
  const f = fields(form, body);
  if (!f.list) return { status: 400, body: f.missing ? { error: "missing", id: f.missing } : { error: "bad request" } };
  if (f.list.some(([k]) => !/^entry\.\d+(\.other_option_response)?$/.test(k))) return { status: 503, body: { error: "not configured" } };
  try {
    const r = await fetch(`https://docs.google.com/forms/d/e/${form.to.id}/formResponse`, {
      method: "POST", body: new URLSearchParams(f.list), redirect: "manual", signal: AbortSignal.timeout(TIMEOUT) });
    return saved(r.status, await r.text(), form.to.mark) ? { status: 200, body: { ok: true } } : { status: 502, body: { error: "not saved" } };
  } catch {
    return { status: 504, body: { error: "unsure" } };
  }
}

async function readBody(request) {
  if (!(request.headers.get("content-type") || "").toLowerCase().startsWith("application/json")) return null;
  if (Number(request.headers.get("content-length") || 0) > MAX_BODY) return null;
  const parts = [];
  let size = 0;
  for await (const c of request.body || []) {      // counted as it arrives: content-length can be missing
    if ((size += c.length) > MAX_BODY) return null;
    parts.push(c);
  }
  return JSON.parse(await new Blob(parts).text());
}

// The only way in from index.js. It has its own body limit and rate limit, shares no state with the download page, and
// whatever goes wrong here ends as this request's own error.
export async function form(request, env, what, { json, limited }) {
  if (request.method !== "POST") return json(405, { error: "method not allowed" });
  if (await limited(env.FORM_LIMIT, request)) return json(429, { error: "slow down" });
  let body = null;
  try { body = await readBody(request); } catch { /* not JSON, or cut off: a bad request */ }
  try {
    const r = await run(what, body, env);
    return json(r.status, r.body);
  } catch {
    return json(500, { error: "form" });
  }
}

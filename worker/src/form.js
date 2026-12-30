// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// The tester form at /form#<code>. The page (site/form.html) holds no questions: it asks here.
//   POST /form/open  {"code":"…"}                          200 {"form":{…}}, without where the answers go
//   POST /form/send  {"code","answers","other"} 200 {"ok":true} once Google Forms has said it is saved
//   403 {"error":"code"} · 400 {"error":"bad request"} or {"error":"missing","id"} · 429 · 503 {"error":"not configured"}
//   502 {"error":"not saved"}: Google refused it · 504 {"error":"unsure"}: no answer in time, it may be saved. The page
//   keeps the answers and can try again, so a double shows up as the same answers twice.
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

// The form is Google's own shape: steps (its sections) in order. A step can say what comes after it (next), and a question
// where each of its answers leads (to: {answer: step}); -1 sends the form. path() is the steps a person's answers lead
// through. Only what is on it is checked and sent. A step marked inline opens under the question that leads to it, so it is
// passed over until that question is answered. site/form.html has the same function: change both.
const own = (o, k) => (o && typeof o === "object" && Object.hasOwn(o, k) ? o[k] : undefined);
export function path(steps, answers, other) {
  const seen = [];
  let n = 0;
  while (n >= 0 && n < steps.length && !seen.includes(n)) {
    seen.push(n);
    let go, asks = false;
    for (const i of steps[n].items) if (i.to) { asks = true; const a = own(answers, i.id); go = (typeof a === "string" ? own(i.to, a) : undefined) ?? (typeof own(other, i.id) === "string" ? steps[n].next ?? n + 1 : go); }   // "Something else" goes on to the next section
    if (go === undefined) { go = steps[n].next ?? n + 1; if (asks) while (steps[go]?.inline) go++; }
    n = go;
  }
  return seen;
}

const oneLine = (v) => tidy(v, SHORT).replace(/\n+/g, " ");
const list = (a) => [...new Set(Array.isArray(a) ? a : a === undefined || a === "" ? [] : [a])];

// The answers as Google Forms fields, checked against the form: [[field, value], …], or {missing: id} / {bad: id}.
export function fields(form, body) {
  const out = [], answers = body.answers, on = path(form.steps, answers, body.other);
  for (const i of on.flatMap((n) => form.steps[n].items)) {
    if (i.type === "note") continue;
    const a = own(answers, i.id), entry = form.to.entries[i.id].map((n) => "entry." + n), start = out.length;
    if (i.type === "text" || i.type === "long") {
      const t = i.type === "long" ? tidy(a, LONG) : oneLine(a);
      if (t) out.push([entry[0], t]);
    } else if (i.type === "date" || i.type === "time") {
      if (a !== undefined && a !== "") {
        const m = (i.type === "date" ? /^((?:19|20)\d\d)-(\d\d)-(\d\d)$/ : /^(\d\d):(\d\d)$/).exec(a);
        if (!m) return { bad: i.id };
        (i.type === "date" ? ["_year", "_month", "_day"] : ["_hour", "_minute"]).forEach((k, n) => out.push([entry[0] + k, String(Number(m[n + 1]))]));
      }
    } else if (i.type === "rate" || i.type === "rates") {
      for (const [n, r] of i.rows.entries()) {
        const got = list(own(a, r));
        if (!got.every((v) => i.cols.includes(v)) || (i.type === "rate" && got.length > 1)) return { bad: i.id };
        if (i.req && !got.length) return { missing: i.id };
        for (const v of got) out.push([entry[n], v]);
      }
    } else {
      const got = list(a), o = i.other ? oneLine(own(body.other, i.id)) : "";
      if (!got.every((v) => i.opts.includes(v)) || (i.type !== "many" && got.length + (o ? 1 : 0) > 1)) return { bad: i.id };
      for (const v of got) out.push([entry[0], v]);
      if (o) out.push([entry[0], "__other_option__"], [entry[0] + ".other_option_response", o]);
    }
    if (i.req && out.length === start) return { missing: i.id };
  }
  // Google only takes a form of several sections as finished when it is told which ones were gone through.
  out.push(["fvv", "1"], ["pageHistory", on.join(",")]);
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
  if (!/^[\w-]{20,100}$/.test(form.to?.id || "") || !(typeof form.to.mark === "string" && form.to.mark.trim().length >= 8)) return { status: 503, body: { error: "not configured" } };
  const f = fields(form, body);
  if (!f.list) return { status: 400, body: f.missing ? { error: "missing", id: f.missing } : { error: "bad request" } };
  if (f.list.some(([k]) => !/^(entry\.\d+(\.other_option_response|_(year|month|day|hour|minute))?|fvv|pageHistory)$/.test(k))) return { status: 503, body: { error: "not configured" } };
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

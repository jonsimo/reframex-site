// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// The tester form's server side, with a made-up form and a stand-in for Google Forms. Its own run: node --test test/form.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";
import { seal, unseal, fields, saved } from "../src/form.js";

const CODE = "TEST0000TEST0000TEST", MARK = "SAVED-TEST-1";
const FORM = {
  steps: [
    { title: "t", items: [{ id: "name", type: "text", q: "n", req: true }, { id: "one", type: "one", q: "o", other: true, opts: ["x", "y"] }] },
    { items: [{ id: "many", type: "many", q: "m", other: true, opts: ["x", "y", "z"] }, { id: "rate", type: "rate", q: "r", rows: ["r1", "r2"], cols: ["bad", "good"] }] },
    { items: [{ id: "broke", type: "one", q: "b", req: true, opts: ["Yes", "No"] },
      { id: "what", type: "long", q: "w", when: ["broke", "Yes"] }, { id: "where", type: "one", q: "wh", other: true, opts: ["x"], when: ["broke", "Yes"] },
      { id: "long", type: "long", q: "l", unless: ["broke", "Yes"] }] }],
  to: { id: "1FAIpQLTestTestTestTestTest", mark: MARK, entries: { name: "2", one: "3", long: "4", many: "5", "rate/r1": "6", "rate/r2": "7", ref: "8",
    broke: "9", what: "10", where: "11" } },
};
const DATA = await seal(FORM, CODE);
const A = { ref: "abc1234567", answers: { name: "Ann", broke: "No" }, other: {} };                      // the least anyone can send
const B = { ref: "abc1234567", answers: { name: "Ann", many: ["x", "z"], rate: { r1: "good", r2: "bad" }, broke: "Yes", what: "it jumped" }, other: {} };
const ask = (what, body, env = {}, init = {}) => worker.fetch(new Request("https://reframex.jonsimo.com/form/" + what,
  { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body), ...init }), { FORM_DATA: DATA, ...env });
async function withGoogle(answer, run) {
  const real = globalThis.fetch, calls = [];
  globalThis.fetch = async (url, init) => { calls.push({ url: String(url), body: String(init.body), redirect: init.redirect }); return answer(); };
  try { return { out: await run(), calls }; } finally { globalThis.fetch = real; }
}
const thanks = () => new Response(`<html><div>${MARK}</div></html>`);

test("feedback: the right code opens the form, and never says where the answers go", async () => {
  const r = await ask("open", { code: "test0000-test0000-test" }), t = await r.text();
  assert.equal(r.status, 200);
  assert.equal(JSON.parse(t).form.steps[0].title, "t");
  assert.ok(!t.includes("1FAIp") && !t.includes("entries") && !t.includes(MARK));
  assert.equal(r.headers.get("cache-control"), "no-store");
});
test("feedback: a wrong, short, missing or odd code is refused, for sending too, and Google is never asked", async () => {
  const { calls } = await withGoogle(thanks, async () => {
    for (const code of ["TEST0000TEST0000TESU", "TEST", "", undefined, 5, null, {}, "x".repeat(9000)])
      for (const what of ["open", "send"]) assert.equal((await ask(what, { ...A, code })).status, 403, String(code).slice(0, 30));
  });
  assert.equal(calls.length, 0);
  assert.equal(await unseal("not base64!", CODE), null);
  assert.equal(await unseal(DATA.slice(0, -8) + "AAAAAAA=", CODE), null);
});
test("feedback: no form yet, GET, a body that isn't JSON or is too big", async () => {
  assert.equal((await ask("open", { code: CODE }, { FORM_DATA: await seal({ ...FORM, to: undefined }, CODE) })).status, 200);
  assert.equal((await ask("send", { ...A, code: CODE }, { FORM_DATA: await seal({ ...FORM, to: undefined }, CODE) })).status, 503);
  assert.equal((await worker.fetch(new Request("https://reframex.jonsimo.com/form/open"), { FORM_DATA: DATA })).status, 405);
  assert.equal((await ask("open", 0, {}, { body: "{" })).status, 400);
  assert.equal((await ask("send", { ...A, code: CODE, answers: { name: "x".repeat(140000) } })).status, 400);
  // no content-length: refused after the limit, not after all of it
  let sent = 0;
  const endless = new ReadableStream({ pull(c) { sent += 65536; sent > 50e6 ? c.close() : c.enqueue(new Uint8Array(65536).fill(32)); } });
  assert.equal((await ask("send", 0, {}, { body: endless, duplex: "half" })).status, 400);
  assert.ok(sent < 1e6, `read ${sent}`);
  assert.equal((await ask("open", { code: CODE }, { FORM_LIMIT: { limit: async () => ({ success: false }) } })).status, 429);
});
test("feedback: a send reaches Google with every answer in its own field", async () => {
  const { out, calls } = await withGoogle(thanks, () => ask("send", { ...B, code: CODE, other: { many: " my own & more " } }));
  assert.equal(out.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, "https://docs.google.com/forms/d/e/1FAIpQLTestTestTestTestTest/formResponse");
  assert.equal(calls[0].redirect, "manual");
  assert.deepEqual([...new URLSearchParams(calls[0].body)], [["entry.2", "Ann"], ["entry.5", "x"], ["entry.5", "z"],
    ["entry.5", "__other_option__"], ["entry.5.other_option_response", "my own & more"], ["entry.6", "good"], ["entry.7", "bad"], ["entry.9", "Yes"], ["entry.10", "it jumped"], ["entry.8", "abc1234567"]]);
});
test("feedback: a name and one yes or no are enough; what is missing is named; answers that aren't on the form are refused", () => {
  assert.deepEqual(fields(FORM, A).list, [["entry.2", "Ann"], ["entry.9", "No"], ["entry.8", "abc1234567"]]);
  const a = (x) => ({ ...B, answers: { ...B.answers, ...x } });
  assert.deepEqual(fields(FORM, {}), { missing: "name" });
  assert.deepEqual(fields(FORM, a({ name: "   " })), { missing: "name" });
  assert.deepEqual(fields(FORM, { ...A, answers: { name: "Ann" } }), { missing: "broke" });
  assert.deepEqual(fields(FORM, a({ broke: "Maybe" })), { bad: "broke" });
  assert.deepEqual(fields(FORM, a({ one: "nope" })), { bad: "one" });
  assert.deepEqual(fields(FORM, { ...a({ one: "x" }), other: { one: "both" } }), { bad: "one" });
  assert.deepEqual(fields(FORM, a({ rate: { r1: "constructor" } })), { bad: "rate" });
  assert.deepEqual(fields(FORM, a({ rate: { r1: "good" } })).list.filter(([k]) => /[67]$/.test(k)), [["entry.6", "good"]]);   // one row alone is fine
  // line breaks survive in a long answer, control characters don't, and length is capped
  const long = fields(FORM, a({ what: "a\r\nb\u0000c" + "é".repeat(9000) })).list.find(([k]) => k === "entry.10")[1];
  assert.ok(long.startsWith("a\nb c") && long.length === 4000);
});
test("feedback: bug answers go only with a Yes, whatever the page sends", () => {
  const all = { ...B.answers, what: "typed, then changed to No", where: "not even an option", long: "annoyed" };
  const keys = (broke) => fields(FORM, { ...B, answers: { ...all, broke }, other: { where: "x" } }).list?.map(([k]) => k);
  const no = keys("No");
  assert.ok(!no.some((k) => k.startsWith("entry.10") || k.startsWith("entry.11")) && no.includes("entry.4"));
  const yes = fields(FORM, { ...B, answers: { ...all, where: "x" } }).list.map(([k]) => k);
  assert.ok(yes.includes("entry.10") && yes.includes("entry.11") && !yes.includes("entry.4"));
  // a condition can't be met by something every object has
  assert.deepEqual(fields({ ...FORM, steps: [{ items: [{ id: "what", type: "long", q: "w", when: ["constructor", Object] }] }] }, A).list, [["entry.8", "abc1234567"]]);
});
test("feedback: only Google's own thank-you counts as saved", async () => {
  assert.equal(saved(200, `<div>${MARK}</div>`, MARK), true);
  assert.equal(saved(200, `<form action="x"></form><script>"${MARK}"</script>`, MARK), false);   // the form again: refused
  const send = () => ask("send", { ...A, code: CODE });
  for (const [answer, status, error] of [
    [() => new Response("<form></form>" + MARK, { status: 400 }), 502, "not saved"],
    [() => new Response("closed"), 502, "not saved"],
    [() => new Response(null, { status: 302, headers: { location: "https://accounts.google.com/" } }), 502, "not saved"],
    [() => new Response("", { status: 429 }), 502, "not saved"],
    [() => { throw new DOMException("slow", "TimeoutError"); }, 504, "unsure"],
  ]) {
    const { out } = await withGoogle(answer, send);
    assert.equal(out.status, status);
    assert.equal((await out.json()).error, error);
  }
});
test("feedback: long answers in any script fit; a form locked without its thank-you text sends nothing; weak codes are refused", async () => {
  const { out, calls } = await withGoogle(thanks, () => ask("send", { ...A, code: CODE, answers: { name: "語".repeat(200), broke: "Yes", what: "語\n".repeat(1500), left: "語".repeat(9000) } }));
  assert.equal(out.status, 200);
  assert.equal(calls.length, 1);
  for (const mark of ["", undefined, "x"]) {
    const FORM_DATA = await seal({ ...FORM, to: { ...FORM.to, mark } }, CODE);
    const r = await withGoogle(() => new Response("This form is closed. undefined x"), () => ask("send", { ...A, code: CODE }, { FORM_DATA }));
    assert.equal(r.out.status, 503);
    assert.equal(r.calls.length, 0);
  }
  await assert.rejects(seal(FORM, "SHORT-CODE-1234"), /16/);
});
test("feedback: its rate limit is its own (Cloudflare counts by namespace_id across the account)", () => {
  const ids = ["../wrangler.toml.example", "../../link-worker/wrangler.toml.example"].flatMap((f) =>
    [...readFileSync(new URL(f, import.meta.url), "utf8").matchAll(/^namespace_id = "(\d+)"/gm)].map((m) => m[1]));
  assert.ok(ids.length >= 5);
  assert.equal(new Set(ids).size, ids.length);
});

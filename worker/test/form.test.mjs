// Copyright (c) 2026 Jon Simo Inc. All rights reserved.
// The tester form's server side, with a made-up form and a stand-in for Google Forms. Its own run: node --test test/form.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker from "../src/index.js";
import { seal, unseal, fields, path, saved } from "../src/form.js";

const CODE = "TEST0000TEST0000TEST", MARK = "SAVED-TEST-1";
const FORM = {
  steps: [
    { title: "t", items: [{ id: "name", type: "text", q: "n", req: true }, { id: "one", type: "one", q: "o", other: true, opts: ["x", "y"] }] },
    { items: [{ id: "note", type: "note", q: "-" }, { id: "many", type: "many", q: "m", other: true, opts: ["x", "y", "z"] },
      { id: "rate", type: "rate", q: "r", rows: ["r1", "r2"], cols: ["bad", "good"] }, { id: "rates", type: "rates", q: "rs", rows: ["r1", "r2"], cols: ["a", "b"] }] },
    { items: [{ id: "broke", type: "one", q: "b", req: true, opts: ["Yes", "No"], to: { Yes: 3, No: 4 } }] },
    { inline: true, next: 5, items: [{ id: "what", type: "long", q: "w", req: true }, { id: "where", type: "one", q: "wh", other: true, opts: ["x"] }] },
    { inline: true, next: 5, items: [{ id: "long", type: "long", q: "l" }] },
    { items: [{ id: "day", type: "date", q: "d" }, { id: "at", type: "time", q: "a" }, { id: "go", type: "one", q: "g", opts: ["on", "stop"], to: { on: 6, stop: -1 } }] },
    { items: [{ id: "last", type: "text", q: "z", req: true }] }],
  to: { id: "1FAIpQLTestTestTestTestTest", mark: MARK, entries: { name: ["2"], one: ["3"], long: ["4"], many: ["5"], rate: ["6", "7"], rates: ["12", "13"],
    broke: ["9"], what: ["10"], where: ["11"], day: ["14"], at: ["15"], go: ["16"], last: ["17"] } },
};
const DATA = await seal(FORM, CODE);
const A = { answers: { name: "Ann", broke: "No", go: "stop" }, other: {} };                      // the least anyone can send
const B = { answers: { name: "Ann", many: ["x", "z"], rate: { r1: "good", r2: "bad" }, broke: "Yes", what: "it jumped", go: "stop" }, other: {} };
const END = (h) => [["fvv", "1"], ["pageHistory", h]];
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
    ["entry.5", "__other_option__"], ["entry.5.other_option_response", "my own & more"], ["entry.6", "good"], ["entry.7", "bad"], ["entry.9", "Yes"], ["entry.10", "it jumped"], ["entry.16", "stop"], ...END("0,1,2,3,5")]);
});
test("feedback: only what is required is asked for; what is missing is named; answers that aren't on the form are refused", () => {
  assert.deepEqual(fields(FORM, A).list, [["entry.2", "Ann"], ["entry.9", "No"], ["entry.16", "stop"], ...END("0,1,2,4,5")]);
  const a = (x) => ({ ...B, answers: { ...B.answers, ...x } });
  assert.deepEqual(fields(FORM, {}), { missing: "name" });
  assert.deepEqual(fields(FORM, { answers: [] }), { missing: "name" });
  assert.deepEqual(fields(FORM, a({ name: "   " })), { missing: "name" });
  assert.deepEqual(fields(FORM, { ...A, answers: { name: "Ann" } }), { missing: "broke" });
  for (const x of [{ broke: "Maybe" }, { one: "nope" }, { rate: { r1: "constructor" } }, { rate: { r1: ["good", "bad"] } }, { rates: { r2: ["c"] } }, { many: "nope" },
    { day: "5 Dec" }, { day: "2026-12-05T01" }, { day: "20266-12-05" }, { day: "0026-12-05" }, { day: 5 }, { at: "25" }]) assert.deepEqual(fields(FORM, a(x)), { bad: Object.keys(x)[0] }, JSON.stringify(x));
  assert.deepEqual(fields(FORM, { ...a({ one: "x" }), other: { one: "both" } }), { bad: "one" });
  assert.deepEqual(fields(FORM, a({ rate: { r1: "good" } })).list.filter(([k]) => /\.[67]$/.test(k)), [["entry.6", "good"]]);   // one row alone is fine
  const some = fields(FORM, a({ rates: { r1: ["a", "b"], r2: [] }, day: "2026-12-05", at: "09:05" })).list.map((x) => x.join("="));
  for (const x of ["entry.12=a", "entry.12=b", "entry.14_year=2026", "entry.14_month=12", "entry.14_day=5", "entry.15_hour=9", "entry.15_minute=5"]) assert.ok(some.includes(x), x);
  // line breaks survive in a long answer, control characters don't, and length is capped
  const long = fields(FORM, a({ what: "a\r\nb\u0000c" + "é".repeat(9000) })).list.find(([k]) => k === "entry.10")[1];
  assert.ok(long.startsWith("a\nb c") && long.length === 4000);
});
test("feedback: only the steps the answers lead through are checked and sent, whatever the page sends", () => {
  const all = { ...B.answers, what: "typed, then changed to No", where: "not even an option", long: "annoyed", last: "hidden" };
  const no = fields(FORM, { answers: { ...all, broke: "No" }, other: { where: "x" } }).list.map(([k]) => k);
  assert.ok(!no.some((k) => /^entry\.1[017]/.test(k)) && no.includes("entry.4"));
  const yes = fields(FORM, { answers: { ...all, where: "x" } }).list.map(([k]) => k);
  assert.ok(yes.includes("entry.10") && yes.includes("entry.11") && !yes.includes("entry.4"));
  assert.deepEqual(fields(FORM, { answers: { ...B.answers, what: "" } }), { missing: "what" });
  assert.deepEqual(fields(FORM, { answers: { ...A.answers, go: "on" } }), { missing: "last" });
  assert.deepEqual(path(FORM.steps, {}), [0, 1, 2, 5, 6]);                                        // unanswered: nothing has opened yet
  assert.deepEqual(path(FORM.steps, { broke: "constructor" }), [0, 1, 2, 5, 6]);
  assert.deepEqual(path(FORM.steps, {}, { broke: "sort of" }), [0, 1, 2, 3, 5, 6]);                // "Something else" goes on to the next section, as Google does
  assert.deepEqual(path([{ items: [] }, { next: 0, items: [] }], {}), [0, 1]);                   // a loop ends
  assert.deepEqual(path([{ next: -1, items: [] }, { items: [] }], undefined), [0]);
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
  const { out, calls } = await withGoogle(thanks, () => ask("send", { ...A, code: CODE, answers: { name: "語".repeat(200), broke: "Yes", go: "stop", what: "語\n".repeat(1500), left: "語".repeat(9000) } }));
  assert.equal(out.status, 200);
  assert.equal(calls.length, 1);
  for (const mark of ["", undefined, "x", "        "]) {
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

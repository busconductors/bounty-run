// Run via tests/test_dashboard.py (which exports the JS from runner/_report_assets.py)
// or manually: BR_FILTER_DSL_JS=/path/to/dsl.js node --test tests/js/filter_dsl.test.mjs
import test from "node:test";
import assert from "node:assert";
import fs from "node:fs";
import vm from "node:vm";

const src = fs.readFileSync(process.env.BR_FILTER_DSL_JS, "utf8");
vm.runInThisContext(src);
const D = globalThis.BRFilterDSL;

const rec = (o = {}) => ({
  host: "a.example.com", port: "443", severity: "high",
  template: "panel:grafana", category: "panel", status: "new", ...o,
});
const m = (q, r = rec()) => D.evaluate(D.parse(q), r);

test("empty query matches everything", () => {
  assert.strictEqual(D.parse("   "), null);
  assert.strictEqual(D.evaluate(null, rec()), true);
});

test("simple field match, case-insensitive", () => {
  assert.ok(m("severity:HIGH"));
  assert.ok(!m("severity:low"));
  assert.ok(m("host:example"));
  assert.ok(m("port:443"));
  assert.ok(!m("port:44"));
});

test("precedence: NOT > AND > OR", () => {
  // a OR b AND c  ==  a OR (b AND c)
  assert.ok(m("severity:low OR host:example AND port:443"));
  assert.ok(!m("severity:low OR host:example AND port:80"));
  // NOT binds tighter than AND
  assert.ok(m("NOT severity:low AND port:443"));
  assert.ok(!m("NOT severity:high AND port:443"));
  // NOT x AND y == (NOT x) AND y, so with x true it is false even if y true
  assert.ok(!m("NOT host:example AND port:443"));
});

test("parentheses override precedence", () => {
  assert.ok(!m("(severity:low OR host:example) AND port:80"));
  assert.ok(m("(severity:low OR host:example) AND port:443"));
  assert.ok(m("NOT (severity:low OR port:80)"));
});

test("double NOT and implicit AND", () => {
  assert.ok(m("NOT NOT severity:high"));
  assert.ok(m("severity:high port:443"));
  assert.ok(!m("severity:high port:80"));
});

test("quoted values allow spaces and keywords", () => {
  assert.ok(m('template:"panel:grafana"'));
  assert.ok(m("template:'panel:grafana'"));
  assert.ok(m('template:"grafana" AND NOT template:"x y"'));
  assert.ok(m('host:"a AND b"', rec({ host: "a AND b.test" })));
  assert.ok(m('host:"say \\"hi\\""', rec({ host: 'say "hi"' })));
});

test("regex values", () => {
  assert.ok(m("host:/^a\\.example\\.com$/"));
  assert.ok(!m("host:/^b\\./"));
  assert.ok(m("host:/EXAMPLE/i"));
  assert.ok(!m("host:/EXAMPLE/"));
  assert.ok(m("port:/^(80|443)$/"));
});

test("unknown field is an error", () => {
  assert.throws(() => D.parse("colour:red"), /unknown field/i);
});

test("syntax errors throw", () => {
  for (const q of ["severity:", "severity", "AND severity:high", "severity:high AND",
    "(severity:high", "severity:high)", 'host:"abc', "host:/(/", "NOT", "host:/abc"]) {
    assert.throws(() => D.parse(q), Error, q);
  }
});

test("fields list", () => {
  assert.deepStrictEqual(
    [...D.FIELDS].sort(),
    ["category", "host", "port", "severity", "status", "template"]);
});

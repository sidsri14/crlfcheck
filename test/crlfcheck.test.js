import test from "node:test";
import assert from "node:assert/strict";
import {
  auditText,
  countBySeverity,
  scoreOf,
  formatReport,
  ruleSummary,
} from "../src/index.js";

const ids = (text) => auditText(text).findings.map((f) => f.rule).sort();
const hit = (text, id) => ids(text).filter((r) => r === id).length;

const clean = () => `const ALLOWED_PATHS = new Set(["/home", "/docs"]);
function safeRedirect(res, next) {
  const target = ALLOWED_PATHS.has(next) ? next : "/";
  res.setHeader("Location", target);
  res.statusCode = 302;
  res.end();
}`;

test("allowlisted redirect produces no findings", () => {
  const report = auditText(clean());
  assert.equal(report.findings.length, 0, JSON.stringify(report.findings));
  assert.equal(report.score, 100);
  assert.equal(report.pass, true);
});

test("C001 flags concatenated request value in setHeader", () => {
  assert.equal(hit(`res.setHeader("Location", "/next?u=" + req.query.next);`, "C001"), 1);
  assert.equal(hit(clean(), "C001"), 0);
});

test("C001 flags template-interpolated header value", () => {
  const line = "res.setHeader('X-User', `${req.headers['x-user']}`);";
  assert.equal(hit(line, "C001"), 1);
  assert.equal(hit(clean(), "C001"), 0);
});

test("C001 ignores static header values", () => {
  assert.equal(hit(`res.setHeader("Cache-Control", "no-store");`, "C001"), 0);
});

test("C002 flags writeHead headers built from request params", () => {
  assert.equal(hit(`res.writeHead(302, { Location: "/u/" + req.params.id });`, "C002"), 1);
  assert.equal(hit(clean(), "C002"), 0);
});

test("C002 ignores static writeHead headers", () => {
  assert.equal(hit(`res.writeHead(200, { "Content-Type": "application/json" });`, "C002"), 0);
});

test("C003 flags redirect target built from request input", () => {
  assert.equal(hit(`res.redirect("/search?q=" + req.query.q);`, "C003"), 1);
  assert.equal(hit(`res.redirect(\`/u/\${req.params.id}\`);`, "C003"), 1);
  assert.equal(hit(clean(), "C003"), 0);
});

test("C003 ignores static redirect targets", () => {
  assert.equal(hit(`res.redirect("/login");`, "C003"), 0);
});

test("C004 flags literal CR/LF escape inside a header call", () => {
  assert.equal(hit(`res.setHeader("X-Test", "a\\r\\nX-Injected: 1");`, "C004"), 1);
  assert.equal(hit(clean(), "C004"), 0);
});

test("C005 flags Content-Disposition filename from request input", () => {
  const line = "res.setHeader('Content-Disposition', `attachment; filename=\"${req.query.name}\"`);";
  assert.equal(hit(line, "C005"), 1);
  assert.equal(hit(`res.setHeader("Content-Disposition", "attachment; filename=report.pdf");`, "C005"), 0);
  assert.equal(hit(clean(), "C005"), 0);
});

test("C006 flags self-declared examples", () => {
  assert.equal(hit(`// EXAMPLE ONLY - DO NOT USE`, "C006"), 1);
  assert.equal(hit(clean(), "C006"), 0);
});

test("commented lines stay silent for line rules", () => {
  assert.equal(hit(`// res.setHeader("Location", "/x" + req.query.next);`, "C001"), 0);
  assert.equal(hit(`# res.redirect("/x" + req.query.q);`, "C003"), 0);
  assert.equal(hit(`// res.setHeader("X", "a\\r\\n")`, "C004"), 0);
});

test("one file can raise several findings", () => {
  const bad = `res.setHeader("Location", "/next?u=" + req.query.next);
res.writeHead(302, { Location: "/u/" + req.params.id });
res.redirect("/search?q=" + req.query.q);
// EXAMPLE ONLY - DO NOT USE`;
  const report = auditText(bad);
  const rules = report.findings.map((f) => f.rule).sort();
  assert.ok(rules.includes("C001"));
  assert.ok(rules.includes("C002"));
  assert.ok(rules.includes("C003"));
  assert.ok(rules.includes("C006"));
  assert.equal(report.pass, false);
  assert.equal(report.score, 100 - 10 - 10 - 5 - 2);
});

test("scoring and counts follow severity weights", () => {
  assert.equal(scoreOf([]), 100);
  assert.equal(scoreOf([{ severity: "high" }]), 90);
  assert.equal(scoreOf([{ severity: "medium" }, { severity: "low" }]), 93);
  assert.deepEqual(countBySeverity([{ severity: "high" }, { severity: "low" }]), { high: 1, medium: 0, low: 1 });
});

test("formatReport names the rule and the fix", () => {
  const text = formatReport(auditText(`res.redirect("/search?q=" + req.query.q);`));
  assert.match(text, /C003/);
  assert.match(text, /fix:/);
});

test("ruleSummary lists six rules in order", () => {
  const rules = ruleSummary();
  assert.equal(rules.length, 6);
  assert.deepEqual(rules.map((r) => r.id), ["C001", "C002", "C003", "C004", "C005", "C006"]);
});

test("invalid input throws", () => {
  assert.throws(() => auditText(42), TypeError);
  assert.throws(() => auditText(null), TypeError);
});

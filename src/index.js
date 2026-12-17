// Audit code text for CRLF injection / HTTP response-splitting shapes:
//   - header values built by concatenating or interpolating request input
//   - writeHead() headers built from request input
//   - redirect() targets built from request input
//   - literal CR/LF escapes inside header-setting calls
//   - Content-Disposition filenames built from request input
//   - self-declared examples/fixtures
//
// Line-scoped regexes over text — nothing runs, no response object is touched,
// no HTTP library is loaded. A clean report means "no obvious CRLF shape",
// not "responses cannot be split".
//

const WEIGHT = { high: 10, medium: 5, low: 2 };

const linesWith = (text, re) => {
  const hits = [];
  text.split(/\r?\n/).forEach((line, i) => {
    try {
      if (re.test(line)) hits.push(i + 1);
    } catch { /* ignore */ }
  });
  return hits;
};

const lineOf = (text, n) => String(text).split(/\r?\n/)[n - 1] || "";
const commentLine = (line) =>
  /^\s*(#|\/\/|\/\*|\*)/.test(line) || /crlfcheck:ignore/i.test(line);
const filtered = (text, re) =>
  linesWith(text, re).filter((n) => !commentLine(lineOf(text, n)));
const fmtLines = (hits) => `line(s) ${hits.slice(0, 6).join(", ")}`;

// Dynamic value built from request data: template interpolation or concat.
const TAINT = "\\$\\{|\\+\\s*(?:req\\.|request\\.|query\\.|params\\.|body\\.|input\\b|user\\b)|(?:req\\.|request\\.|query\\.|params\\.|body\\.|input\\b)[^)]*\\+";

export const RULES = [
  {
    id: "C001",
    severity: "high",
    title: "Header value built from request input",
    test(ctx) {
      const re = new RegExp("\\b(?:setHeader|appendHeader|addHeader)\\s*\\([^)]*(?:" + TAINT + ")", "i");
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Validate against an allowlist or encode the value (no CR/LF). Node rejects raw CR/LF in header values, but proxies and older stacks may not.",
  },
  {
    id: "C002",
    severity: "high",
    title: "writeHead headers built from request input",
    test(ctx) {
      const re = new RegExp("\\bwriteHead\\s*\\([^)]*(?:" + TAINT + ")", "i");
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Use fixed header names/values or strict allowlists. Never place raw request strings into a headers object passed to writeHead.",
  },
  {
    id: "C003",
    severity: "medium",
    title: "Redirect target built from request input",
    test(ctx) {
      const re = new RegExp("\\b(?:redirect|forward)\\s*\\([^)]*(?:" + TAINT + ")", "i");
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Resolve redirects against an allowlist of paths and reject values containing CR, LF, or control characters before setting Location.",
  },
  {
    id: "C004",
    severity: "medium",
    title: "Literal CR/LF escape inside a header call",
    test(ctx) {
      const re = /\b(?:setHeader|appendHeader|addHeader|writeHead)\s*\([^)]*(?:\\r\\n|\\n|\\r)/i;
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Do not embed line breaks in header values; split multi-value headers into separate setHeader calls or use an array value.",
  },
  {
    id: "C005",
    severity: "medium",
    title: "Content-Disposition filename built from request input",
    test(ctx) {
      const re = /\bContent-Disposition\b[^\n]*(?:\$\{|\+\s*(?:req\.|request\.|query\.|params\.|body\.|input\b|user\b))/i;
      const hits = filtered(ctx.text, re);
      return hits.length ? fmtLines(hits) : null;
    },
    fix: "Generate a safe filename (basename + allowlisted characters) and encode it (RFC 5987 filename*) rather than interpolating user input.",
  },
  {
    id: "C006",
    severity: "low",
    title: "Example marker suggests fixture, not live code",
    test(ctx) {
      if (/EXAMPLE ONLY|DO NOT USE|SAMPLE (REQUEST|RESPONSE|HEADERS?)|TEST ONLY|FIXTURE ONLY/i.test(ctx.text)) {
        return "file declares itself an example";
      }
      return null;
    },
    fix: "Confirm before ignoring: examples copy-pasted into services keep live-looking header-injection holes that tests never exercise.",
  },
];

export function auditText(text, options = {}) {
  if (typeof text !== "string") throw new TypeError("text must be a string");
  const ctx = { text, files: options.files || null };
  void ctx.files;
  const findings = [];
  for (const rule of RULES) {
    let message = null;
    try {
      message = rule.test(ctx);
    } catch {
      message = null;
    }
    if (message) {
      findings.push({ rule: rule.id, severity: rule.severity, title: rule.title, message, fix: rule.fix });
    }
  }
  return {
    schema: "crlfcheck/report/v1",
    lines: text.split(/\r?\n/).length,
    findings,
    counts: countBySeverity(findings),
    score: scoreOf(findings),
    pass: findings.every((f) => f.severity !== "high"),
  };
}

export function countBySeverity(findings) {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;
  return counts;
}

export function scoreOf(findings) {
  const penalty = findings.reduce((sum, f) => sum + (WEIGHT[f.severity] ?? 0), 0);
  return Math.max(0, 100 - penalty);
}

export function formatReport(report) {
  const lines = [
    `crlfcheck ${report.schema} lines=${report.lines}`,
    `score=${report.score} high=${report.counts.high} medium=${report.counts.medium} low=${report.counts.low} pass=${report.pass}`,
  ];
  for (const f of report.findings) {
    lines.push(`${f.severity.toUpperCase()} ${f.rule} ${f.title}`);
    lines.push(`  why: ${f.message}`);
    lines.push(`  fix: ${f.fix}`);
  }
  if (report.findings.length === 0) lines.push("no findings");
  return lines.join("\n");
}

export function ruleSummary() {
  return RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title }));
}

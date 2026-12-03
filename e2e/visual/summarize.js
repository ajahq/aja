// Reads what the two Playwright passes left in OUT_DIR and prints the result
// of the visual check. Exit status 0 only if everything is clean.
// Usage: node summarize.js OUT_DIR
"use strict";
const fs = require("node:fs");
const path = require("node:path");

const out = process.argv[2];
const rel = (p) => path.relative(path.resolve(out, "..", "..", ".."), p);
const readJSON = (f) => JSON.parse(fs.readFileSync(f, "utf8"));

function tests(report) {
  const found = [];
  const walk = (suite) => {
    for (const spec of suite.specs || []) {
      for (const t of spec.tests || []) found.push({ title: spec.title, results: t.results });
    }
    for (const s of suite.suites || []) walk(s);
  };
  for (const s of report.suites || []) walk(s);
  return found;
}

// The setup page has its own pass (before the seeding): add its tests.
function both(dir) {
  const all = tests(readJSON(path.join(out, dir, "report.json")));
  const extra = path.join(out, dir, "report-setup.json");
  return fs.existsSync(extra) ? all.concat(tests(readJSON(extra))) : all;
}

let base;
let cand;
try {
  base = both("base");
  cand = both("cand");
} catch (err) {
  console.log("visual-check: a browser pass produced no report (" + err.message + ")");
  console.log("see " + rel(path.join(out, "base.log")) + " and " + rel(path.join(out, "cand.log")));
  process.exit(1);
}

const diffDir = path.join(out, "diffs");
fs.mkdirSync(diffDir, { recursive: true });
const differing = new Map();
const errors = [];
for (const t of cand) {
  const r = t.results[t.results.length - 1];
  if (!r || r.status === "passed") continue;
  const files = (r.attachments || []).filter((a) => a.path && a.name.endsWith(".png"));
  if (!files.length) {
    errors.push(t.title + ": " + ((r.error && r.error.message) || r.status).split("\n")[0]);
    continue;
  }
  const kept = [];
  for (const a of files) {
    const kind = /-diff\.png$/.test(a.path)
      ? "diff"
      : /-actual\.png$/.test(a.path)
        ? "actual"
        : "expected";
    const dest = path.join(diffDir, t.title + "-" + kind + ".png");
    fs.copyFileSync(a.path, dest);
    kept.push(dest);
  }
  const msg = ((r.errors && r.errors[0] && r.errors[0].message) || "").match(
    /(\d+ pixels?[^\n]*|Expected an image[^\n]*)/,
  );
  differing.set(t.title, { files: kept, note: msg ? msg[1] : "" });
}
for (const t of base) {
  const r = t.results[t.results.length - 1];
  if (r && r.status !== "passed")
    errors.push(
      "reference pass, " +
        t.title +
        ": " +
        (((r.error && r.error.message) || r.status) + "").split("\n")[0],
    );
}

const pagesDiffering = new Map();
for (const [id, d] of differing) {
  const m = /^(.*)-(\d+-(?:light|dark))$/.exec(id);
  const list = pagesDiffering.get(m[1]) || [];
  list.push({ variant: m[2], note: d.note });
  pagesDiffering.set(m[1], list);
}

const results = [];
const rdir = path.join(out, "cand", "results");
if (fs.existsSync(rdir))
  for (const f of fs.readdirSync(rdir)) results.push(readJSON(path.join(rdir, f)));
const axe = results.filter((r) => r.axe.length);
const scroll = results.filter((r) => r.scroll);
const consoleErrors = results.filter((r) => r.console.length);
const missing = cand.length - results.length;

const pageCount = new Set(results.map((r) => r.page)).size;
console.log("");
console.log("visual-check summary");
console.log(
  "  compared " +
    cand.length +
    " screenshots (" +
    pageCount +
    " pages, widths 1280 and 375, light and dark)",
);
console.log("  differing screenshots: " + differing.size + " (" + pagesDiffering.size + " pages)");
for (const [name, variants] of [...pagesDiffering].sort()) {
  console.log("    " + name + ": " + variants.map((v) => v.variant).join(", "));
  console.log("      diff images: " + rel(path.join(diffDir, name + "-*-diff.png")));
  if (variants[0].note) console.log("      e.g. " + variants[0].variant + ": " + variants[0].note);
}
console.log("  axe serious or critical violations: " + axe.length + " page(s)");
for (const r of axe) for (const v of r.axe) console.log("    " + r.id + ": " + v);
console.log("  horizontal page scroll: " + scroll.length + " page(s)");
for (const r of scroll)
  console.log("    " + r.id + ": scrollWidth " + r.scroll.scroll + " > " + r.scroll.client);
console.log("  console errors: " + consoleErrors.length + " page(s)");
for (const r of consoleErrors) for (const c of r.console) console.log("    " + r.id + ": " + c);
if (errors.length || missing > 0) {
  console.log("  tests that could not run: " + (errors.length + Math.max(missing, 0)));
  for (const e of errors) console.log("    " + e);
}
const bad =
  differing.size +
  axe.length +
  scroll.length +
  consoleErrors.length +
  errors.length +
  (missing > 0 ? 1 : 0);
console.log(bad ? "visual-check: FAILED (images in " + rel(diffDir) + ")" : "visual-check: clean");
process.exit(bad ? 1 : 0);

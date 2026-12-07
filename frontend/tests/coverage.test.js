import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { coverageView } from "../src/lib/coverage.js";

const cov = { checked: [{ key: "ports", label: "Open ports", detail: "1000 ports tried, 2 open" }], not_checked: [{ key: "exposed", label: "Exposed files", detail: "blocked" }],
  not_applicable: [{ key: "wordpress", label: "WordPress", detail: "this is not a WordPress site" }], note: "We never log in.", older_scan: false };

test("the box counts and groups what was checked, what could not be checked and what did not apply", () => {
  const view = coverageView(cov);
  assert.equal(view.summary, "1 checked \u00b7 1 couldn\u2019t check \u00b7 1 not applicable");
  assert.deepEqual(view.groups.map(g => g.title), ["Checked", "Could not check", "Not applicable"]);
  assert.equal(view.complete, false);
  assert.equal(coverageView({ ...cov, not_checked: [] }).complete, true);
  assert.match(coverageView({ ...cov, older_scan: true }).older, /before some of today's checks existed/);
});

test("missing or odd data shows no box rather than an empty or clean-looking one", () => {
  for (const odd of [null, undefined, "x", {}, { checked: "all" }, { checked: [null, 5, { label: 3 }] }]) assert.equal(coverageView(odd), null);
  const view = coverageView({ checked: [{ label: "<img src=x>", detail: { a: 1 } }] });
  assert.equal(view.groups[0].rows[0].label, "<img src=x>");      // shown escaped by React
  assert.equal(view.groups[0].rows[0].detail, "");
});

test("the website page and the report (and so the PDF) show the box, with no raw HTML", () => {
  const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf-8");
  assert.match(read("Console.jsx"), /<CoverageBox coverage=\{data\.coverage\} \/>/);
  assert.match(read("ReportView.jsx"), /<CoverageBox coverage=\{data\.coverage\} print \/>/);
  assert.match(read("CoverageBox.jsx"), /What we checked/);
  assert.ok(!/dangerouslySetInnerHTML/.test(read("CoverageBox.jsx")));
});

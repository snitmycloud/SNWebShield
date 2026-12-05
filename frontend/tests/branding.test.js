import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { MAX_LOGO_BYTES, activeBranding, logoProblem, neutralText, reportTitle } from "../src/lib/branding.js";

const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8");

test("only a small PNG or JPEG is offered to the server", () => {
  assert.equal(logoProblem({ type: "image/png", size: 10 }), "");
  assert.equal(logoProblem({ type: "image/jpeg", size: MAX_LOGO_BYTES }), "");
  assert.match(logoProblem({ type: "image/svg+xml", size: 10 }), /SVG is not accepted/);
  assert.match(logoProblem({ type: "image/png", size: MAX_LOGO_BYTES + 1 }), /200 KB/);
});

test("branding is used only while the server says it is active", () => {
  const branding = { company_name: "Acme", powered_by: true };
  assert.equal(activeBranding({ active: true, branding }), branding);
  assert.equal(activeBranding({ active: false, branding }), null);   // after a downgrade
  assert.equal(activeBranding(null), null);
  assert.equal(reportTitle(branding, "a.example.com"), "Acme - website security report - a.example.com");
});

test("a branded report has neutral source names and nothing else is rewritten", () => {
  const data = neutralText({ a: ["SNWebShield checks", "SNWebShield reviewed rule (x.json)"], b: 3, c: null, d: "snwebshield-verify=abc" });
  assert.deepEqual(data, { a: ["Automated checks", "reviewed rule (x.json)"], b: 3, c: null, d: "snwebshield-verify=abc" });
});

test("the logo is fetched as an image with the session, never from a public address", () => {
  const api = read("lib/api.js");
  assert.match(api, /request\("\/branding\/logo", \{ binary: true \}\)/);
  assert.match(api, /\["image\/png", "image\/jpeg"\]\.includes\(blob\.type\)/);
});

test("the disclaimer and licence notices stay on every report; the powered-by line is the customer's choice", () => {
  const view = read("ReportView.jsx");
  assert.match(view, /\n    <p className="sw-report-foot">\{REPORT_DISCLAIMER\}<\/p>/);
  assert.match(view, /\n    <WpAttribution findings=\{data\.findings \|\| \[\]\} print \/>/);
  assert.match(view, /brand\?\.powered_by && /);
  assert.match(view, /!ready \|\| brandFailed/);
});

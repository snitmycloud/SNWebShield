import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { safeLink, wordfenceDataView, wpAttribution, wpInventory, wpRecords } from "../src/lib/wordpress.js";
import { CONDITIONAL_STEPS, ENGINE_STEPS, checksNotFinished, emptyText, engineProgress, reasonText, sourceLabel } from "../src/lib/findings.js";

const ATTR = { defiant: { notice: "Copyright 2012-2026 Defiant Inc.", license: "Defiant hereby grants you a perpetual license.", license_url: "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/" },
  mitre: { notice: "Copyright 1999-2026 The MITRE Corporation", license: "CVE Usage: MITRE hereby grants you a perpetual license.", license_url: "https://www.cve.org/Legal/TermsOfUse" } };
const finding = (extra = {}) => ({ details: { wp: { count: 2, labels: [], fixed_in: "3.5.6", unpatched: false, attribution: ATTR, records: [
  { id: "a1", title: "Elementor <= 3.1.0 - Stored XSS", cve: "CVE-2021-24891", cvss_score: 6.4, severity: "medium", fixed_in: "3.1.1", record_url: "https://www.wordfence.com/threat-intel/vulnerabilities/id/a1", kev: false },
  { id: "a2", title: "Elementor <= 3.5.5 - Privilege Escalation", cve: "CVE-2022-1329", cvss_score: 8.8, severity: "high", fixed_in: "3.5.6", record_url: "https://www.wordfence.com/threat-intel/vulnerabilities/id/a2", kev: true }], ...extra } } });

test("the vulnerabilities inside a plugin finding each keep their Wordfence record link, CVE, score and fixed version", () => {
  const wp = wpRecords(finding());
  assert.equal(wp.count, 2);
  assert.deepEqual(wp.records.map(r => [r.cve, r.cvss, r.kev, r.fixedIn, r.link]), [["CVE-2021-24891", 6.4, false, "3.1.1", "https://www.wordfence.com/threat-intel/vulnerabilities/id/a1"], ["CVE-2022-1329", 8.8, true, "3.5.6", "https://www.wordfence.com/threat-intel/vulnerabilities/id/a2"]]);
  for (const odd of [null, undefined, {}, { details: {} }, { details: { wp: "x" } }, { details: { wp: { records: "x" } } }]) assert.equal(wpRecords(odd), null);
});

test("hostile values in stored records are shown as plain text or not at all: only https links on expected hosts, only real CVE ids", () => {
  const wp = wpRecords(finding({ records: [{ id: "x".repeat(200), title: "<img src=x onerror=alert(1)>", cve: "javascript:alert(1)", severity: "bogus", record_url: "javascript:alert(1)" },
    { title: "t", record_url: "https://evil.example/https://www.wordfence.com/" }, { title: "ok", record_url: "http://www.wordfence.com/insecure" }, null, { nope: 1 }] }));
  assert.equal(wp.records.length, 3);
  assert.equal(wp.records[0].title, "<img src=x onerror=alert(1)>");    // React shows it escaped; no HTML is ever injected
  assert.equal(wp.records[0].cve, "");
  assert.equal(wp.records[0].severity, "medium");
  assert.equal(wp.records[0].id.length, 64);
  assert.deepEqual(wp.records.map(r => r.link), ["", "", ""]);
  assert.equal(safeLink("https://www.wordfence.com/x"), "https://www.wordfence.com/x");
  assert.equal(safeLink("https://www.cve.org/Legal/TermsOfUse"), "https://www.cve.org/Legal/TermsOfUse");
  assert.equal(safeLink("https://wordfence.com.evil.example/"), "");
  assert.equal(safeLink("not a url"), "");
  assert.equal(safeLink(null), "");
  const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf-8");
  for (const file of ["WpDetails.jsx", "lib/wordpress.js"]) assert.ok(!/dangerouslySetInnerHTML/.test(read(file)), file);
  assert.match(read("WpDetails.jsx"), /rel="noopener noreferrer"/);
});

test("the attribution the licence requires is shown once: Defiant's notice and licence, the MITRE copyright where it applies, and the terms link", () => {
  const a = wpAttribution([{ details: {} }, finding()]);
  assert.equal(a.defiant.notice, "Copyright 2012-2026 Defiant Inc.");
  assert.equal(a.defiant.link, "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/");
  assert.equal(a.mitre.notice, "Copyright 1999-2026 The MITRE Corporation");
  assert.equal(a.mitre.link, "https://www.cve.org/Legal/TermsOfUse");
  assert.equal(a.terms, "https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/");
  const none = wpAttribution([finding({ attribution: {} })]);
  assert.match(none.defiant.notice, /Defiant Inc\. \(Wordfence Intelligence\)/);      // a record without its own notice still gets the standard line
  assert.equal(none.mitre, null);
  assert.equal(wpAttribution([]), null);
  assert.equal(wpAttribution([{ details: {} }]), null);
  assert.equal(wpAttribution(null), null);
});

test("the inventory lists what was found with where each version was read from, and says when the check was limited", () => {
  const inv = wpInventory({ details: { wp_inventory: { requests: 9, failed: 1, capped: true, notes: ["The page loads more plugins or themes than we check in one scan."], items: [
    { kind: "plugin", slug: "elementor", name: "Elementor", version: "3.1.0", source: "readme_txt", status: "affected" },
    { kind: "plugin", slug: "mystery", name: null, version: null, source: null, status: "unknown_version" },
    { kind: "theme", slug: "astra", name: "Astra", version: "4.5.1", source: "asset_ver", status: "no_records", conflict: "x" }, null] } } });
  assert.deepEqual(inv.items.map(i => [i.name, i.version, i.source, i.status, i.affected, i.unknown]), [
    ["Elementor", "3.1.0", "readme.txt", "Known vulnerabilities", true, false],
    ["mystery", "version not visible", "", "Version not visible", false, true],
    ["Astra", "4.5.1", "file address", "No published vulnerabilities", false, false]]);
  assert.equal(inv.capped, true);
  assert.equal(inv.failed, 1);
  assert.equal(wpInventory({ details: {} }), null);
});

test("the admin sees whether the Wordfence data is there, fresh, or missing the key, and nothing shows the key", () => {
  assert.equal(wordfenceDataView(null), null);
  assert.match(wordfenceDataView({ wordfence: { key_set: false, last_success_at: null } }).text, /no Wordfence API key is set \(WORDFENCE_API_KEY in backend\/\.env\)\. WordPress sites are reported as "could not check"/);
  assert.match(wordfenceDataView({ wordfence: { key_set: true, last_success_at: null, last_error: "http_401" } }).text, /never downloaded \(http_401\)/);
  const good = wordfenceDataView({ wordfence: { key_set: true, last_success_at: "2026-12-02T00:00:00Z", records: 44000, fresh: true, age_hours: 5 } });
  assert.equal(good.tone, "good");
  assert.match(good.text, /44000 records, updated 5 h ago/);
  const stale = wordfenceDataView({ wordfence: { key_set: true, last_success_at: "2026-11-01T00:00:00Z", records: 44000, fresh: false, age_hours: 720 } });
  assert.equal(stale.tone, "bad");
  assert.match(stale.text, /STALE: older than 14 days, not used/);
});

test("the WordPress step, its source and its reasons have plain words, and the pages show the records and the attribution", () => {
  assert.equal(CONDITIONAL_STEPS.wordpress, "WordPress plugins and themes");
  assert.equal(ENGINE_STEPS.wordpress, undefined);      // not a core step: older scans never had it
  assert.match(sourceLabel("wordfence"), /Wordfence Intelligence/);
  assert.match(reasonText("wordpress_data_unavailable"), /WordPress vulnerability data is not available/);
  assert.match(reasonText("wordpress_limit_reached"), /more plugins or themes than we check/);
  const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf-8");
  assert.match(read("FindingsPanel.jsx"), /<WpAttribution findings=\{findings\} \/>/);
  assert.match(read("FindingsPanel.jsx"), /<WpRecords finding=\{finding\} \/>/);
  assert.match(read("ReportView.jsx"), /<WpAttribution findings=\{data\.findings \|\| \[\]\} print \/>/);    // the PDF is the report's print view
  assert.match(read("ReportView.jsx"), /<WpRecords finding=\{finding\} \/>/);
  assert.match(read("ReportReview.jsx"), /wordfenceDataView/);
});

test("a WordPress step that could not check is listed with its reason, and a scan without the step (an older scan, or a site that is not WordPress) shows nothing extra", () => {
  const core = { configuration: { state: "ok" }, vulnerabilities: { state: "ok" }, lifecycle: { state: "ok" } };
  const rows = checksNotFinished({ steps: { ...core, wordpress: { state: "could_not_check", reason: "wordpress_data_unavailable" } } });
  assert.deepEqual(rows.filter(r => r.key === "wordpress").map(r => r.text), ["Could not check: our WordPress vulnerability data is not available right now"]);
  assert.deepEqual(checksNotFinished({ steps: core }), []);                                     // older scans have no WordPress step: not "not checked"
  assert.deepEqual(checksNotFinished({ steps: { ...core, wordpress: { state: "not_applicable", reason: "not_wordpress" } } }), []);
  assert.deepEqual(engineProgress({ steps: core }, false).pending, []);
  assert.equal(emptyText({ steps: core }, false), "No findings from these checks. This does not prove that your website has no weaknesses.");
});

test("the admin sees the wait Wordfence asked for, and that nothing is requested before then", () => {
  const future = new Date(Date.now() + 3600 * 1000).toISOString();
  const view = wordfenceDataView({ wordfence: { key_set: true, last_success_at: null, last_error: "http_429", wait_until: future, last_retry_after_seconds: 3000 } });
  assert.match(view.text, /never downloaded \(http_429\)\. WordPress sites are reported as "could not check"\. Wordfence asked us to wait until \d\d:\d\d \(Retry-After: 3000 seconds\); no request is made before then\./);
  assert.match(wordfenceDataView({ wordfence: { key_set: true, last_success_at: null, last_error: "http_429", wait_until: future, last_retry_after_seconds: null } }).text, /\(it did not say how long\)/);
  const past = new Date(Date.now() - 1000).toISOString();
  assert.ok(!/asked us to wait/.test(wordfenceDataView({ wordfence: { key_set: true, last_success_at: null, last_error: "http_429", wait_until: past } }).text));
});

import { test } from "node:test";
import assert from "node:assert/strict";
import { checksNotFinished, cvssText, emptyText, engineProgress, groupFindings, lifecycleTier, panelItems, reasonText, severityCounts, sourceLabel, summaryText }
  from "../src/lib/findings.js";

let counter = 0;
const f = (over = {}) => ({ fingerprint: `fp${counter += 1}`, title: "t", severity: "high", confidence: "confirmed", group: "findings", scored: true, cvss_score: null, ...over });

test("confirmed findings are sorted by severity then score; possible ones go to Needs checking; info is separate", () => {
  const list = [f({ title: "low", severity: "low" }), f({ title: "crit", severity: "critical", cvss_score: 9.8 }), f({ title: "high9", severity: "high", cvss_score: 8.1 }),
    f({ title: "high7", severity: "high", cvss_score: 7.2 }), f({ title: "maybe", severity: "critical", confidence: "possible", group: "needs_checking", scored: false }),
    f({ title: "fyi", severity: "info" })];
  const g = groupFindings(list);
  assert.deepEqual(g.confirmed.map(x => x.title), ["crit", "high9", "high7", "low"]);
  assert.deepEqual(g.needsChecking.map(x => x.title), ["maybe"]);
  assert.deepEqual(g.info.map(x => x.title), ["fyi"]);
});

test("possible findings never count in the severity counts or the summary headline", () => {
  const list = [f({ severity: "critical", group: "needs_checking", confidence: "possible" }), f({ severity: "high" })];
  assert.deepEqual(severityCounts(list), { critical: 0, high: 1, medium: 0, low: 0 });
  assert.equal(summaryText(list), "1 finding (1 high); 1 needs your check");
  assert.equal(summaryText([f({ severity: "critical" }), f({ severity: "medium" }), f({ severity: "medium" })]), "3 findings (1 critical, 2 medium)");
});

test("no findings is worded as 'no findings from these checks', never 'safe' or 'clean'", () => {
  const done = { steps: { configuration: { state: "ok" }, vulnerabilities: { state: "ok" }, lifecycle: { state: "ok" } } };
  const text = summaryText([]) + " " + emptyText(done, false);
  assert.match(text, /No findings from these checks/);
  assert.match(text, /does not prove/);
  assert.doesNotMatch(text, /\b(is safe|are safe|clean|all clear|secure)\b/i);
});

test("when a check did not finish, an empty list is NOT presented as nothing found", () => {
  const unfinished = { steps: { configuration: { state: "ok" }, vulnerabilities: { state: "could_not_check", failed: [{ item: "OpenSSH 6.6.1p1", reason: "timeout" }] }, lifecycle: { state: "ok" } } };
  const text = emptyText(unfinished, false);
  assert.match(text, /did not finish/);
  assert.doesNotMatch(text, /No findings from these checks/);
  assert.equal(emptyText({ steps: {} }, true), "Checking…");
});

test("checks that did not finish are listed in plain words with the reason", () => {
  const result = { steps: {
    configuration: { state: "could_not_check", unchecked: ["TLSv1 on port 443"] },
    vulnerabilities: { state: "could_not_check", failed: [{ item: "Apache 2.4.7", source: "nvd", reason: "http_429" }, { item: "PHP 5.5.9", reason: "timeout", used_old_data: true }] },
    lifecycle: { state: "ok" } } };
  const rows = checksNotFinished(result);
  assert.deepEqual(rows.map(r => r.key), ["configuration", "vulnerabilities"]);
  assert.deepEqual(rows[0].details, ["TLSv1 on port 443: could not be checked"]);
  assert.match(rows[1].details[0], /Apache 2.4.7: the database asked us to slow down/);
  assert.match(rows[1].details[1], /older saved data was used/);
  assert.equal(checksNotFinished({ steps: { lifecycle: { state: "skipped" } } })[0].text, "Not run because the port check did not finish");
  assert.equal(checksNotFinished({ steps: { lifecycle: { state: "stopped" } } })[0].text, "Stopped before it finished");
  assert.deepEqual(checksNotFinished({ steps: {} }), []);
});

test("checks not run yet say 'Not checked yet' while running and 'Not checked' after a stop", () => {
  assert.equal(engineProgress({ steps: { configuration: { state: "ok" } } }, true).text, "Not checked yet.");
  assert.match(engineProgress({ steps: {} }, false).text, /^Not checked: the scan stopped/);
  assert.equal(engineProgress({ steps: { configuration: { state: "ok" }, vulnerabilities: { state: "ok" }, lifecycle: { state: "ok" } } }, false).notChecked, false);
});

test("the two end-of-life tiers use different wording", () => {
  assert.equal(lifecycleTier({ kind: "lifecycle", details: { tier: "ended" } }), "No longer receives security updates");
  assert.equal(lifecycleTier({ kind: "lifecycle", details: { tier: "paid_only" } }), "Only paid extended support remains");
  assert.equal(lifecycleTier({ kind: "vulnerability", details: {} }), null);
});

test("scores, sources and unknown reasons are shown safely", () => {
  assert.equal(cvssText({ cvss_score: 9.8, severity: "critical" }), "CVSS 9.8 (Critical)");
  assert.equal(cvssText({ cvss_score: null }), "");
  assert.equal(sourceLabel("nvd"), "NVD (US National Vulnerability Database)");
  assert.equal(sourceLabel("<script>"), "<script>");           // returned as text; React escapes it
  assert.equal(reasonText("something_new"), "the check did not finish");
});

test("the optional Nuclei engine never makes the findings look incomplete, and is only mentioned when it failed", () => {
  const core = { configuration: { state: "ok" }, vulnerabilities: { state: "ok" }, lifecycle: { state: "ok" } };
  const off = { steps: { ...core, nuclei: { state: "skipped", reason: "disabled" } } };
  assert.deepEqual(checksNotFinished(off), []);
  assert.match(emptyText(off, false), /No findings from these checks/);
  assert.equal(engineProgress(off, false).notChecked, false);
  const failed = { steps: { ...core, nuclei: { state: "could_not_check", reason: "selftest_failed" } } };
  const rows = checksNotFinished(failed);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].key, "nuclei");
  assert.match(rows[0].text, /its safety self-test did not pass, so it stayed off\. Your other results are not affected\./);
  assert.match(emptyText(failed, false), /No findings from these checks/);   // the core checks all finished
  assert.equal(checksNotFinished({ steps: { ...core, nuclei: { state: "not_applicable" } } }).length, 0);
});

test("the list inside a grouped panel finding is shown as plain text and bounded", () => {
  const finding = { details: { panels: [{ name: "WordPress Login", path: "/wp-login.php", template: "wordpress-login" }, { name: "<img src=x onerror=alert(1)>", path: "/a", template: "t" }] } };
  const items = panelItems(finding);
  assert.equal(items.length, 2);
  assert.deepEqual(items[0], { name: "WordPress Login", path: "/wp-login.php", key: "wordpress-login:/wp-login.php" });
  assert.equal(items[1].name, "<img src=x onerror=alert(1)>");   // returned as text; React escapes it
  assert.deepEqual(panelItems({}), []);
  assert.deepEqual(panelItems({ details: { panels: "no" } }), []);
  assert.equal(panelItems({ details: { panels: Array.from({ length: 300 }, (_, i) => ({ name: `p${i}`, path: "/", template: "t" })) } }).length, 100);
});

test("a grouped panel finding is an Info item (Good to know) and a sensitive one counts as Medium", () => {
  const group = { fingerprint: "g", title: "Login or admin pages found: 4", severity: "info", confidence: "confirmed", group: "findings" };
  const sensitive = { fingerprint: "s", title: "phpMyAdmin is reachable from the internet", severity: "medium", confidence: "confirmed", group: "findings" };
  const parts = groupFindings([group, sensitive]);
  assert.deepEqual(parts.info.map(x => x.fingerprint), ["g"]);
  assert.deepEqual(parts.confirmed.map(x => x.fingerprint), ["s"]);
  assert.equal(summaryText([group, sensitive]), "1 finding (1 medium)");
});

import { rowCvss } from "../src/lib/findings.js";
import { vulnerabilitiesPillar } from "../src/lib/pillars.js";
test("possible findings are only under 'needs checking', show their CVSS on the row and are never counted as Critical or High", () => {
  const possible = Array.from({ length: 3 }, (_, i) => ({ fingerprint: `p${i}`, severity: "critical", confidence: "possible", group: "needs_checking", cvss_score: 9.8 - i }));
  const real = [{ fingerprint: "r1", severity: "high", confidence: "confirmed", group: "findings", cvss_score: null }];
  const groups = groupFindings([...possible, ...real]);
  assert.equal(groups.needsChecking.length, 3);
  assert.deepEqual(groups.confirmed.map(f => f.fingerprint), ["r1"]);
  assert.equal(rowCvss(possible[0]), "CVSS 9.8 · not counted");
  assert.equal(rowCvss({ cvss_score: null }), "");
  const site = { verification_status: "verified", id: 1, domain: "x.example.com", summary: { counts: { critical: 0, high: 1, medium: 0, low: 0 }, needs_checking: 3 } };
  const pillar = vulnerabilitiesPillar([site]);
  assert.equal(pillar.counts.critical, 0);
  assert.equal(pillar.confirmed, 1);
  assert.equal(pillar.needsChecking, 3);
});

import { setupInfo } from "../src/lib/findings.js";
test("a finding that applies only in specific setups says so in plain words, for any shape of data", () => {
  const f = { details: { setup: { label: "Applies only in specific setups", conditions: ["the server runs Alpine Linux", "it uses musl"] } } };
  assert.deepEqual(setupInfo(f), { label: "Applies only in specific setups", text: "Only if the server runs Alpine Linux and it uses musl." });
  assert.equal(setupInfo({ details: { setup: { label: "Applies only in specific setups", conditions: [] } } }).text, "Only together with another component or setting.");
  for (const odd of [null, undefined, {}, { details: {} }, { details: { setup: {} } }, { details: { setup: { label: 5 } } }]) assert.equal(setupInfo(odd), null);
  assert.equal(setupInfo({ details: { setup: { label: "x", conditions: [1, null, "ok"] } } }).text, "Only if ok.");
});

test("access now blocked is its own state: not open, not counted as fixed, with the firewall note", async () => {
  const { BLOCKED_LABEL, BLOCKED_NOTE, changesText, groupFindings, stateText } = await import("../src/lib/findings.js");
  const f = { fingerprint: "a", severity: "high", group: "findings", title: "x", state: { status: "access_blocked", blocked_at: "2026-12-03T10:00:00Z" } };
  const groups = groupFindings([f]);
  assert.deepEqual([groups.blocked.length, groups.confirmed.length, groups.fixed.length, groups.needsChecking.length], [1, 0, 0, 0]);
  assert.equal(stateText(f), "Access now blocked – likely fixed (2026-12-03)");
  assert.equal(BLOCKED_LABEL, "Access now blocked – likely fixed");
  assert.match(BLOCKED_NOTE, /firewall could also cause this; check from another network/);
  assert.match(changesText({ new: 0, fixed: 0, unchanged: 1, access_blocked: 2 }), /2 access now blocked \(likely fixed\)/);
});

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { epssText, exploitDataView, fixFirst, fixFirstSummary, intelInfo, isKev, kevLine, KEV_LABEL } from "../src/lib/intel.js";
import { groupFindings } from "../src/lib/findings.js";
import { vulnerabilitiesPillar } from "../src/lib/pillars.js";
import { REASONS, checkSummaryLine, csvFileName, reportProblem, reportStatusView } from "../src/lib/reports.js";

const f = (extra = {}) => ({ fingerprint: extra.title || Math.random().toString(36), title: "t", severity: "high", confidence: "possible", group: "needs_checking", cvss_score: 7, state: { status: "open" }, ...extra });
const kev = (extra = {}) => ({ kev_status: "listed", kev: { name: "Apache flaw", due: "2024-01-23", ransomware: false }, epss_status: "available", epss: { score: 0.97 }, ...extra });
const notListed = { kev_status: "not_listed", kev: null, epss_status: "available", epss: { score: 0.01 } };

test("EPSS is shown as a plain percentage, 'less than 1%' for tiny values and nothing for bad data", () => {
  assert.equal(epssText(0.97), "97%");
  assert.equal(epssText(0.004), "less than 1%");
  assert.equal(epssText(1), "100%");
  for (const bad of [null, undefined, "0.5", -0.1, 1.5, NaN]) assert.equal(epssText(bad), "");
});

test("a CISA-listed finding gets the label 'Actively exploited – fix first'; a possible one says to fix it first IF it applies", () => {
  const confirmed = intelInfo(f({ confidence: "confirmed", group: "findings", intel: kev() }));
  assert.equal(confirmed.kev.label, KEV_LABEL);
  assert.equal(confirmed.kev.ifApplies, false);
  assert.match(confirmed.kev.note, /used by attackers in the real world/);
  assert.match(confirmed.kev.due, /CISA asks to fix it by/);
  const possible = intelInfo(f({ intel: kev({ kev: { due: null, ransomware: true } }) }));
  assert.equal(possible.kev.ifApplies, true);
  assert.match(possible.kev.note, /fix it first if it does/);
  assert.equal(possible.kev.ransomware, true);
  assert.equal(possible.epss.text, "Chance of exploitation in the next 30 days: 97%");
});

test("missing exploit data says 'not available', never 'not exploited'", () => {
  const info = intelInfo(f({ intel: { kev_status: "unavailable", kev: null, epss_status: "unavailable", epss: null } }));
  assert.equal(info.kev, null);
  assert.equal(info.epss, null);
  assert.equal(info.unavailable.length, 2);
  assert.ok(!JSON.stringify(info).toLowerCase().includes("not exploited"));
  assert.equal(intelInfo(f({ intel: notListed })).kev, null);          // listed nowhere: nothing is claimed either way
  assert.equal(intelInfo(f({ intel: notListed })).unavailable.length, 0);
  assert.equal(intelInfo(f()), null);                                   // a finding without a CVE has no exploit data
  assert.equal(isKev(f({ intel: kev() })), true);
  assert.equal(isKev(f({ intel: notListed })), false);
});

test("KEV findings come first inside 'Needs checking' and inside the confirmed list", () => {
  const list = [f({ title: "critical-no-kev", severity: "critical", cvss_score: 9.8, intel: notListed }), f({ title: "medium-kev", severity: "medium", cvss_score: 5, intel: kev() }),
    f({ title: "high-no-kev", severity: "high", cvss_score: 8, intel: notListed }),
    f({ title: "c-low", severity: "low", confidence: "confirmed", group: "findings", cvss_score: null }), f({ title: "c-medium-kev", severity: "medium", confidence: "confirmed", group: "findings", intel: kev() }),
    f({ title: "c-high", severity: "high", confidence: "confirmed", group: "findings" })];
  const groups = groupFindings(list);
  assert.deepEqual(groups.needsChecking.map(x => x.title), ["medium-kev", "critical-no-kev", "high-no-kev"]);
  assert.deepEqual(groups.confirmed.map(x => x.title), ["c-medium-kev", "c-high", "c-low"]);
});

test("the Fix first list has open KEV findings only: confirmed first, then may-apply, highest EPSS first; fixed and accepted ones are left out", () => {
  const list = [f({ title: "maybe-low-epss", intel: kev({ epss: { score: 0.1 } }) }), f({ title: "maybe-high-epss", intel: kev({ epss: { score: 0.9 } }) }),
    f({ title: "sure", confidence: "confirmed", group: "findings", intel: kev({ epss: { score: 0.2 } }) }), f({ title: "not-kev", intel: notListed }),
    f({ title: "fixed", intel: kev(), state: { status: "fixed" } }), f({ title: "accepted", intel: kev(), state: { status: "accepted" } }), f({ title: "no-intel" })];
  const items = fixFirst(list);
  assert.deepEqual(items.map(i => i.title), ["sure", "maybe-high-epss", "maybe-low-epss"]);
  assert.deepEqual(items.map(i => i.confirmed), [true, false, false]);
  assert.equal(items[0].epss, "20%");
  assert.equal(fixFirstSummary(items), "3 actively exploited issues: 1 confirmed, 2 may apply to your server.");
  assert.equal(fixFirstSummary(fixFirst([])), "");
  assert.deepEqual(fixFirst(null), []);
});

test("the dashboard card shows how many findings are actively exploited and how many of them may apply", () => {
  assert.equal(kevLine({ confirmed: 0, possible: 0 }), "");
  assert.equal(kevLine({ confirmed: 2, possible: 0 }), "2 actively exploited");
  assert.equal(kevLine({ confirmed: 1, possible: 3 }), "4 actively exploited (3 may apply)");
  assert.equal(kevLine(undefined), "");
  const site = (kevCounts) => ({ id: 1, domain: "a.example.com", verification_status: "verified", summary: { counts: { critical: 0, high: 0, medium: 0, low: 0 }, needs_checking: 5, kev: kevCounts } });
  const pillar = vulnerabilitiesPillar([site({ confirmed: 1, possible: 2 }), site({ confirmed: 0, possible: 3 })]);
  assert.deepEqual(pillar.kev, { confirmed: 1, possible: 5 });
  assert.equal(pillar.counts.critical, 0);                               // actively exploited never turns into Critical/High counts
});

test("the admin sees when exploit data was updated and a loud warning when it is stale or never loaded", () => {
  const fresh = { last_success_at: "2026-12-01T00:00:00Z", records: 1810, fresh: true, age_hours: 5, last_error: null };
  assert.equal(exploitDataView({ kev: fresh, epss: { ...fresh, records: 140 } }).tone, "good");
  const stale = exploitDataView({ kev: { ...fresh, fresh: false, age_hours: 240, last_error: "timeout" }, epss: fresh });
  assert.equal(stale.tone, "bad");
  assert.match(stale.rows[0].text, /STALE/);
  assert.match(stale.rows[0].text, /10 days ago/);
  const never = exploitDataView({ kev: { last_success_at: null, last_error: null, records: 0 }, epss: { last_success_at: null, last_error: "malformed", records: 0 } });
  assert.match(never.rows[0].text, /never loaded/);
  assert.match(never.rows[1].text, /malformed/);
  assert.equal(exploitDataView(null), null);
});

test("report form checks: a reason is needed, 'something else' needs a few words, comments are capped", () => {
  assert.equal(REASONS.length, 4);
  assert.equal(reportProblem("does_not_apply", ""), "");
  assert.equal(reportProblem("nonsense", ""), "Choose a reason.");
  assert.match(reportProblem("something_else", "short"), /few words/);
  assert.equal(reportProblem("something_else", "the version is wrong here"), "");
  assert.match(reportProblem("does_not_apply", "x".repeat(501)), /under 500/);
});

test("the owner sees the status of a report in plain words and can report again after the review", () => {
  assert.equal(reportStatusView(null), null);
  const open = reportStatusView({ status: "open", created_at: "2026-12-01T10:00:00Z" });
  assert.match(open.text, /You reported this on/);
  assert.equal(open.canReportAgain, false);
  const wrong = reportStatusView({ status: "confirmed_wrong", reviewed_at: "2026-12-02T10:00:00Z", admin_note: "Applies only to Alpine." });
  assert.match(wrong.text, /Confirmed wrong/);
  assert.match(wrong.text, /Applies only to Alpine\./);
  assert.equal(wrong.canReportAgain, true);
  assert.match(reportStatusView({ status: "needs_info", reviewed_at: "2026-12-02T10:00:00Z" }).text, /more information/);
  assert.equal(checkSummaryLine({ check_id: "cve:CVE-1", reports: 1, confirmed_wrong: 1, confirmed_right: 0, open: 0 }), "cve:CVE-1: 1 report, 1 confirmed wrong, 0 right, 0 open");
  assert.equal(csvFileName(new Date("2026-12-01T10:00:00Z")), "finding-reports-2026-12-01.csv");
});

test("the Report a wrong result button is on every kind of finding card, and report text is never inserted as HTML", () => {
  const panel = readFileSync(new URL("../src/FindingsPanel.jsx", import.meta.url), "utf-8");
  assert.ok((panel.match(/\{\.\.\.shared\}/g) || []).length >= 6, "confirmed, needs checking, lower scored, accepted, fixed and Information cards");
  for (const file of ["ReportWrong.jsx", "ReportReview.jsx", "FixFirst.jsx", "FindingsPanel.jsx", "ReportView.jsx"]) {
    assert.ok(!/dangerouslySetInnerHTML/.test(readFileSync(new URL(`../src/${file}`, import.meta.url), "utf-8")), file);
  }
  assert.match(readFileSync(new URL("../src/ReportWrong.jsx", import.meta.url), "utf-8"), /if \(!site\?\.scan_now\) return null/);   // owners only
});

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { distroDataView, distroInfo, resolvedItems, resolvedLine, resolvedSummary, statusWords } from "../src/lib/distro.js";
import { fixFirst } from "../src/lib/intel.js";

const detail = (extra = {}) => ({ details: { distro: { distro: "Ubuntu", release: "14.04", package: "openssh", installed: "1:6.6p1-2ubuntu2.13", status: "vulnerable_fix_exists", fixed_in: "1:6.6p1-2ubuntu2.20", note: "Ubuntu fixed this in 1:6.6p1-2ubuntu2.20; the version your server reports is older.", source: "Ubuntu security data", pro_only: false, ...extra } } });
const kev = { kev_status: "listed", kev: { name: "Apache SSRF", due: "2021-12-15" }, epss_status: "available", epss: { score: 1 } };

test("each Ubuntu verdict has plain words and the technical details show the installed and the fixed version and the source", () => {
  for (const status of ["fixed", "not_affected", "vulnerable_fix_exists", "esm_only", "unfixed", "fix_exists_version_unknown"]) assert.ok(statusWords(status), status);
  const info = distroInfo(detail());
  assert.equal(info.headline, "Ubuntu has a fix; your version is older");
  assert.equal(info.confirms, true);
  assert.deepEqual(info.lines.slice(0, 3), ["Ubuntu 14.04, package openssh", "Version your server reports: 1:6.6p1-2ubuntu2.13", "Fixed in: 1:6.6p1-2ubuntu2.20"]);
  assert.equal(info.source, "Ubuntu security data");
  assert.equal(distroInfo(detail({ status: "esm_only", pro_only: true })).lines[2], "Fixed in: 1:6.6p1-2ubuntu2.20 (Ubuntu Pro / ESM only)");
  const unknown = distroInfo(detail({ status: "fix_exists_version_unknown", installed: null }));
  assert.equal(unknown.confirms, false);
  assert.ok(unknown.lines.includes("Your server does not show its exact package version."));
  for (const odd of [null, undefined, {}, { details: {} }, { details: { distro: "x" } }, { details: { distro: { status: "something-new" } } }]) assert.equal(distroInfo(odd), null);
});

test("the Resolved or not applicable list says 'fixed according to the version your server reports' and shows installed, fixed-in or not-affected, and the source", () => {
  const line = resolvedLine({ cve: "CVE-2018-15473", title: "OpenSSH 6.6.1p1 (CVE-2018-15473)", severity: "medium", cvss_score: 5.3, status: "fixed", installed: "1:6.6p1-2ubuntu2.13", fixed_in: "1:6.6p1-2ubuntu2.11",
    source: "Ubuntu security data", reason: "Fixed according to the version your server reports (1:6.6p1-2ubuntu2.13): Ubuntu fixed it in 1:6.6p1-2ubuntu2.11." });
  assert.equal(line.status, "Fixed by Ubuntu");
  assert.match(line.reason, /Fixed according to the version your server reports/);
  assert.equal(line.installed, "1:6.6p1-2ubuntu2.13");
  assert.equal(line.fixedIn, "1:6.6p1-2ubuntu2.11");
  assert.equal(line.source, "Fixed by Ubuntu");
  assert.equal(line.kev, false);
  const na = resolvedLine({ cve: "CVE-2021-40438", status: "not_affected", reason: "Ubuntu says 14.04 is not affected (code not present).", source: "Ubuntu security tracker", severity: "critical", intel: kev });
  assert.equal(na.status, "Not affected on your Ubuntu release");
  assert.equal(na.kev, true);
  assert.equal(na.epss, "100%");
  assert.match(na.kevText, /Actively exploited \(CISA\) – but not applicable here: Ubuntu says 14.04 is not affected/);
});

test("a CISA-listed item that is resolved stays visible, first in the list, with its badge and the reason", () => {
  const items = resolvedItems([{ cve: "CVE-2019-0001", severity: "critical", cvss_score: 9.8, status: "fixed" }, { cve: "CVE-2021-40438", severity: "high", cvss_score: 7, status: "not_affected", intel: kev, reason: "code not present" },
    { cve: "CVE-2019-0002", severity: "low", cvss_score: 2, status: "fixed" }, null, {}]);
  assert.deepEqual(items.map(i => i.cve), ["CVE-2021-40438", "CVE-2019-0001", "CVE-2019-0002"]);
  assert.match(resolvedSummary(items), /1 of them is on CISA's actively exploited list, so you can see we did not miss it/);
  assert.match(resolvedSummary(items), /2 fixed according to the version your server reports, 1 not affecting your release/);
  assert.equal(resolvedSummary([]), "");
  assert.deepEqual(resolvedItems(null), []);
});

test("a resolved CISA-listed item is no longer in the Fix first list (resolved items are not findings)", () => {
  const finding = { fingerprint: "a", cve_id: "CVE-2024-38475", title: "Apache", severity: "critical", confidence: "possible", group: "needs_checking", intel: kev, state: { status: "open" } };
  assert.deepEqual(fixFirst([finding]).map(i => i.cve), ["CVE-2024-38475"]);
  assert.deepEqual(fixFirst([]), []);         // CVE-2021-40438 is only in resolved_by_distro, so it is not passed here
});

test("the admin sees when Ubuntu's data was updated and a loud warning when it is stale or never loaded", () => {
  assert.equal(distroDataView(null), null);
  assert.match(distroDataView({ ubuntu: { last_success_at: null, last_error: "too_large" } }).text, /never loaded \(too_large\)\. Findings keep the "may already be fixed" doubt; nothing is called fixed\./);
  const good = distroDataView({ ubuntu: { last_success_at: "2026-12-01T00:00:00Z", records: 41000, statuses_cached: 80, fresh: true, age_hours: 5, last_error: null } });
  assert.equal(good.tone, "good");
  assert.match(good.text, /41000 fix records, 80 cached statuses, updated 5 h ago/);
  const stale = distroDataView({ ubuntu: { last_success_at: "2026-11-01T00:00:00Z", records: 41000, statuses_cached: 0, fresh: false, age_hours: 720, last_error: null } });
  assert.equal(stale.tone, "bad");
  assert.match(stale.text, /STALE: older than 14 days, not used/);
});

test("the pages show Resolved or not applicable and the Ubuntu details, and never say 'probably fixed'", () => {
  const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf-8");
  assert.match(read("FindingsPanel.jsx"), /<ResolvedByDistro items=\{resolved\} \/>/);
  assert.match(read("ReportView.jsx"), /<ResolvedByDistro items=\{data\.resolved_by_distro \|\| \[\]\} print \/>/);
  assert.match(read("Console.jsx"), /resolved=\{data\.resolved_by_distro \|\| \[\]\}/);
  assert.match(read("ResolvedByDistro.jsx"), /Resolved or not applicable \(\{items\.length\}\)/);
  for (const file of ["lib/distro.js", "ResolvedByDistro.jsx", "FindingsPanel.jsx", "ReportView.jsx"]) assert.ok(!/probably fixed/i.test(read(file)), file);
  assert.ok(!/dangerouslySetInnerHTML/.test(read("ResolvedByDistro.jsx")));
});

test("a not-applicable resolved line says why, and a grouped finding lists its CVEs with their labels", async () => {
  const { groupItems, setupInfo } = await import("../src/lib/findings.js");
  const line = resolvedLine({ cve: "CVE-2026-59998", status: "not_applicable", reason: "NVD: needs Windows Active Directory. This server runs Ubuntu.", source: "SNWebShield reviewed rule (cve_components.json)", severity: "medium" });
  assert.equal(line.status, "Does not apply to this server");
  assert.match(line.reason, /Windows Active Directory/);
  const group = groupItems({ details: { group: { count: 2, critical_because: ["CVE-2026-35414: on the CISA list of actively exploited vulnerabilities"], items: [
    { cve: "CVE-2023-38408", severity: "critical", cvss_score: 9.8, status: "esm_only", pro_only: true, label: "Affects client tools on the server, not the SSH service itself", feature: "ssh-agent", kev: false },
    { cve: "CVE-2026-60000", severity: "high", cvss_score: 7.5, status: "unfixed", label: "Applies only if this feature is configured", feature: "GSSAPI (Kerberos) login", kev: true }, null, { cve: 5 }] } } });
  assert.equal(group.count, 2);
  assert.deepEqual(group.items.map(i => [i.cve, i.status, i.label]), [["CVE-2023-38408", "Fixed only in Ubuntu Pro (ESM)", "Affects client tools on the server, not the SSH service itself"], ["CVE-2026-60000", "No fix from Ubuntu for your release", "Applies only if this feature is configured"]]);
  assert.equal(group.items[1].kev, true);
  assert.equal(groupItems({ details: {} }), null);
  assert.equal(groupItems(null), null);
  assert.equal(setupInfo({ details: { setup: { label: "Affects client tools on the server, not the SSH service itself", conditions: [], text: "It is about the scp command." } } }).text, "It is about the scp command.");
  assert.equal(setupInfo({ details: { setup: { label: "Applies only in specific setups", conditions: ["Windows"] } } }).text, "Only if Windows.");
  const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf-8");
  assert.match(read("FindingsPanel.jsx"), /data-testid="group-list"/);
  assert.ok(!/dangerouslySetInnerHTML/.test(read("FindingsPanel.jsx")) && !/dangerouslySetInnerHTML/.test(read("ReportView.jsx")));
});

test("each resolved item shows its own source in the agreed words and the summary counts each kind", async () => {
  const { sourceWords } = await import("../src/lib/distro.js");
  assert.deepEqual(["fixed", "not_affected", "condition_not_met", "not_applicable", "something-new"].map(sourceWords),
    ["Fixed by Ubuntu", "Not affected (Ubuntu)", "Condition not met (NVD)", "Not applicable (SNwebshield reviewed rule)", "Resolved"]);
  const items = resolvedItems([{ cve: "CVE-2019-0001", status: "fixed" }, { cve: "CVE-2019-0002", status: "not_affected" }, { cve: "CVE-2026-123158", status: "condition_not_met", reason: "NVD says this applies only if the server runs Alpine Linux, which is not the case for this server." },
    { cve: "CVE-2026-59998", status: "not_applicable", reason: "Windows AD only" }]);
  assert.deepEqual(Object.fromEntries(items.map(i => [i.cve, i.source])), { "CVE-2019-0001": "Fixed by Ubuntu", "CVE-2019-0002": "Not affected (Ubuntu)", "CVE-2026-123158": "Condition not met (NVD)", "CVE-2026-59998": "Not applicable (SNwebshield reviewed rule)" });
  assert.equal(items.find(i => i.cve === "CVE-2026-123158").status, "Its conditions are not met on this server");
  const summary = resolvedSummary(items);
  assert.match(summary, /1 fixed according to the version your server reports, 1 not affecting your release, 1 whose conditions are not met on this server, 1 not applicable \(reviewed rule\)/);
});

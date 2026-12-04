import { test } from "node:test";
import assert from "node:assert/strict";
import { healthLines, crawlLine, timingRows, paceLine } from "../src/lib/health.js";

const base = { scans: 0, statuses: { completed: 0, incomplete: 0, refused: 0, running: 0, queued: 0 }, duration_seconds: { median: null, longest: null }, stuck_queued: 0, completed_without_score: [] };

test("no scans is said, not shown as healthy numbers", () => {
  assert.deepEqual(healthLines(base), { summary: "No scans in this period.", warnings: [] });
});

test("outcomes, duration and warnings are written out", () => {
  const view = healthLines({ ...base, scans: 3, statuses: { completed: 2, incomplete: 1, refused: 0, running: 0, queued: 0 }, duration_seconds: { median: 44, longest: 90 }, stuck_queued: 1, completed_without_score: ["a"] });
  assert.match(view.summary, /3 scans: 2 completed, 1 incomplete/);
  assert.match(view.summary, /44 s \(median\)/);
  assert.equal(view.warnings.length, 2);
});

test("pages crawled are worded per outcome", () => {
  assert.equal(crawlLine({ pages: 1, partial: false, finished: true }), "1 page");
  assert.equal(crawlLine({ pages: 40, partial: true, finished: true }), "40 pages (partial: crawl time limit reached)");
  assert.equal(crawlLine({ pages: 3, partial: false, finished: false }), "3 pages (the check did not finish)");
});

test("step times are listed with start, duration and outcome; a step that never ran says so", () => {
  const rows = timingRows([{ step: "ports", start: 1.2, seconds: 30, outcome: "ok" }, { step: "zap", start: null, seconds: 0, outcome: "skipped" }]);
  assert.deepEqual([rows[0].start, rows[0].duration, rows[0].outcome], ["1.2 s", "30 s", "finished"]);
  assert.deepEqual([rows[1].start, rows[1].duration, rows[1].outcome], ["not run", "-", "skipped"]);
  assert.deepEqual(timingRows(undefined), []);
});

test("the pace line says whether Nuclei and ZAP ran together", () => {
  assert.match(paceLine({ slow: true, reason: "slow_answers", median_seconds: 1.4, samples: 22 }), /ZAP ran after Nuclei/);
  assert.match(paceLine({ slow: false, reason: null, median_seconds: 0.2, samples: 22 }), /ran together/);
});

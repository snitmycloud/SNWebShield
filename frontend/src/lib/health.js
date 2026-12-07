import { STEP_LABELS } from "./detect.js";

export function healthLines(data) {
  const s = data.statuses, d = data.duration_seconds;
  const summary = data.scans === 0 ? "No scans in this period."
    : `${data.scans} scan${data.scans === 1 ? "" : "s"}: ${s.completed} completed, ${s.incomplete} incomplete, ${s.refused} refused, ${s.running + s.queued} not finished yet.`
      + (d.median === null ? "" : ` A completed scan took ${d.median} s (median), ${d.longest} s at most.`);
  const warnings = [];
  if (data.stuck_queued) warnings.push(`${data.stuck_queued} ${data.stuck_queued === 1 ? "scan has" : "scans have"} been waiting for more than 10 minutes: is the scan worker running?`);
  if (data.completed_without_score.length) warnings.push(`${data.completed_without_score.length} completed ${data.completed_without_score.length === 1 ? "scan has" : "scans have"} no point on the score trend yet (it is filled in when the trend is opened).`);
  return { summary, warnings };
}

export function crawlLine(c) {
  const pages = `${c.pages} page${c.pages === 1 ? "" : "s"}`;
  return !c.finished ? `${pages} (the check did not finish)` : c.partial ? `${pages} (partial: crawl time limit reached)` : pages;
}

const OUTCOMES = { ok: "finished", could_not_check: "could not check", not_applicable: "does not apply", skipped: "skipped", stopped: "stopped" };

export function timingRows(timings) {
  return (Array.isArray(timings) ? timings : []).map(t => ({
    key: t.step, label: t.step === "prepare" ? "Ownership check and address" : STEP_LABELS[t.step] || t.step,
    start: t.start === null ? "not run" : `${t.start} s`, duration: t.start === null ? "-" : `${t.seconds} s`,
    outcome: t.step === "prepare" ? "finished" : OUTCOMES[t.outcome] || t.outcome,
  }));
}

const PACE_REASONS = { slow_answers: "slow answers", few_samples: "too few answers to judge", rate_limited: "the site rate-limited us" };

export function paceLine(pace) {
  if (!pace) return "";
  const measured = pace.median_seconds === null ? "no answers measured" : `median answer ${pace.median_seconds} s over ${pace.samples} requests`;
  return pace.slow ? `Treated as a slow site (${PACE_REASONS[pace.reason] || pace.reason}; ${measured}): ZAP ran after Nuclei.`
    : `Site speed was normal (${measured}): Nuclei and ZAP ran together.`;
}

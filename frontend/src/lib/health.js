export function healthLines(data) {
  const s = data.statuses, d = data.duration_seconds;
  const summary = data.scans === 0 ? "No scans in this period."
    : `${data.scans} scan${data.scans === 1 ? "" : "s"}: ${s.completed} completed, ${s.incomplete} incomplete, ${s.refused} refused, ${s.running + s.queued} not finished yet.`
      + (d.median === null ? "" : ` A completed scan took ${d.median} s (median), ${d.longest} s at most.`);
  const warnings = [];
  if (data.stuck_queued) warnings.push(`${data.stuck_queued} scan(s) have been waiting for more than 10 minutes: is the scan worker running?`);
  if (data.completed_without_score.length) warnings.push(`${data.completed_without_score.length} completed scan(s) have no point on the score trend yet (it is filled in when the trend is opened).`);
  return { summary, warnings };
}

export function crawlLine(c) {
  const pages = `${c.pages} page${c.pages === 1 ? "" : "s"}`;
  return !c.finished ? `${pages} (the check did not finish)` : c.partial ? `${pages} (partial: crawl time limit reached)` : pages;
}

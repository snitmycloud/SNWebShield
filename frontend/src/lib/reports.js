// "Report a wrong result": the reasons, the checks done before sending (the server has the last word), and words for the answer.

export const REASONS = [
  ["does_not_apply", "This does not apply to my website"],
  ["already_fixed", "I already fixed it"],
  ["wrong_version", "The software version is wrong"],
  ["something_else", "Something else"],
];
export const COMMENT_MAX = 500;
export const COMMENT_MIN_OTHER = 10;

export function reportProblem(reason, comment) {
  if (!REASONS.some(([id]) => id === reason)) return "Choose a reason.";
  const text = String(comment || "").trim();
  if (text.length > COMMENT_MAX) return `Please keep the comment under ${COMMENT_MAX} characters.`;
  if (reason === "something_else" && text.length < COMMENT_MIN_OTHER) return "Please say in a few words what is wrong.";
  return "";
}

const day = iso => (iso ? new Date(iso).toLocaleDateString("en-IN", { dateStyle: "medium" }) : "");
export const STATUS_WORDS = { open: "Reported", confirmed_wrong: "Confirmed wrong", confirmed_right: "Checked: the result is right", needs_info: "We need more information" };

// The line shown under a finding that was reported. Nothing about who reviewed it is shown to the owner.
export function reportStatusView(report) {
  if (!report) return null;
  const open = report.status === "open";
  const text = open ? `You reported this on ${day(report.created_at)}. We will look at it.`
    : `${STATUS_WORDS[report.status] || report.status} (${day(report.reviewed_at)}).${report.admin_note ? ` ${report.admin_note}` : ""}`;
  return { open, tone: open ? "info" : report.status === "confirmed_wrong" ? "good" : report.status === "needs_info" ? "warn" : "muted", text, canReportAgain: !open };
}

// Admin list helpers
export const REVIEW_OUTCOMES = [["confirmed_wrong", "Confirmed wrong"], ["confirmed_right", "Result is right"], ["needs_info", "Needs more info"]];

export function checkSummaryLine(row) {
  return `${row.check_id}: ${row.reports} report${row.reports === 1 ? "" : "s"}, ${row.confirmed_wrong} confirmed wrong, ${row.confirmed_right} right, ${row.open} open`;
}

export function csvFileName(date = new Date()) {
  return `finding-reports-${date.toISOString().slice(0, 10)}.csv`;
}

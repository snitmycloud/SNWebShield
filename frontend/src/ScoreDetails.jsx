import { scoreExplanation } from "./lib/report.js";

// The score per area and how it was worked out.
export default function ScoreDetails({ summary }) {
  const lines = scoreExplanation(summary);
  if (!lines.length) return null;
  return <div className="sw-score-details" data-testid="score-details">
    {summary.categories && <ul className="sw-score-cats">{summary.categories.map(c => <li key={c.key} data-testid="score-category"><span>{c.label}</span> <b>{c.grade}</b> {c.score}/100
      <small> {c.problems ? `${c.problems} to fix` : "nothing found"}</small></li>)}</ul>}
    {lines.map(line => <p key={line} className="sw-note">{line}</p>)}
  </div>;
}

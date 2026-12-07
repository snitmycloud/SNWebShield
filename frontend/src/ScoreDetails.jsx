import React from "react";
import { categoryText, scoreExplanation } from "./lib/report.js";

// The score per area. How it was worked out sits behind one small link (screen only).
export default function ScoreDetails({ summary }) {
  const lines = scoreExplanation(summary);
  if (!lines.length) return null;
  return <div className="sw-score-details" data-testid="score-details">
    {summary.categories && <ul className="sw-score-cats">{summary.categories.map(c => { const t = categoryText(c);
      return <li key={c.key} data-testid="score-category"><span>{c.label}</span> {t.grade && <><b>{t.grade}</b> {c.score}/100</>}<small>{t.text}</small></li>; })}</ul>}
    <details className="sw-how sw-noprint" data-testid="score-how"><summary>How is this calculated?</summary>
      {lines.map(line => <p key={line} className="sw-note">{line}</p>)}</details>
  </div>;
}

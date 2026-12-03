import { hostingRisk } from "./lib/report.js";

export default function HostingRisk({ summary }) {
  const risk = hostingRisk(summary);
  return risk ? <span className={`sw-hosting-risk tone-${risk.tone}`} data-testid="hosting-risk">{risk.text}</span> : null;
}

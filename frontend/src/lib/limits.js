// One sentence for every limit, with the time in the viewer's own zone. The fields come from the API (backend/app/services/limits.py).
export function localTime(value, locale, timeZone) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : new Intl.DateTimeFormat(locale, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", timeZone }).format(date);
}

export function limitText(detail, locale, timeZone) {
  if (!detail?.used) return detail?.message || "";
  const time = detail.available_at ? localTime(detail.available_at, locale, timeZone) : "";
  return [detail.used, detail.next && time ? `${detail.next} available at ${time}.` : "", detail.upgrade ? "Upgrade for more." : "", detail.hint || ""]
    .filter(Boolean).join(" ");
}

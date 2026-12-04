import { parseHash } from "./monitor.js";

export function badgeText(unread) {
  return unread > 99 ? "99+" : unread > 0 ? String(unread) : "";
}

export function bellLabel(unread) {
  return unread > 0 ? `Notifications, ${unread} unread` : "Notifications";
}

// Only a place inside the app is ever followed: the website id and tab are read from the "#/websites/..." part.
export function target(item) {
  const place = parseHash(item?.link);
  return place?.page === "websites" ? { id: place.openId, tab: place.tab } : { id: item?.website_id, tab: null };
}

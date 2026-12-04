import React, { useState } from "react";
import { Bell } from "lucide-react";
import { api } from "./lib/api.js";
import { localTime } from "./lib/limits.js";
import { badgeText, bellLabel, target } from "./lib/notifications.js";

// The same events as the email alerts, whether or not email is switched on for them.
export default function NotificationBell({ data, onData, onOpen }) {
  const [open, setOpen] = useState(false), [error, setError] = useState("");
  const items = data?.items || [], unread = data?.unread || 0;
  const change = async work => { setError(""); try { onData(await work()); } catch (e) { setError(e.message); } };
  const show = item => {
    setOpen(false);
    if (!item.read) change(() => api.readNotification(item.id));
    const place = target(item);
    onOpen(place.id, place.tab);
  };
  return <div className="sw-bell" onKeyDown={e => e.key === "Escape" && setOpen(false)}>
    <button type="button" className="icon-button" aria-label={bellLabel(unread)} aria-expanded={open} onClick={() => setOpen(o => !o)} data-testid="bell">
      <Bell size={17} />{unread > 0 && <span className="sw-bell-count" data-testid="bell-count">{badgeText(unread)}</span>}</button>
    {open && <div className="sw-bell-panel panel" role="region" aria-label="Notifications" data-testid="bell-panel">
      <div className="sw-bell-head"><b>Notifications</b>
        {unread > 0 && <button type="button" className="text-button" onClick={() => change(() => api.readAllNotifications(Math.max(...items.map(i => i.id))))}>Mark all as read</button>}</div>
      {(error || data?.failed) && <p className="form-error" role="alert">{error || "Notifications could not be loaded. They may be out of date."}</p>}
      {!data ? <p className="sw-note">Loading…</p> : items.length === 0 ? !data.failed && <p className="sw-note">Nothing yet.</p>
        : <ul>{items.map(item => <li key={item.id} className={item.read ? "" : "unread"}>
          <button type="button" onClick={() => show(item)}>
            <b>{item.title}</b><small>{item.website} · {localTime(item.created_at)}{!item.read && " · New"}</small>
            {item.message && <span>{item.message}</span>}</button></li>)}</ul>}
    </div>}
  </div>;
}

import test from "node:test";
import assert from "node:assert/strict";

import { badgeText, bellLabel, target } from "../src/lib/notifications.js";

test("the badge shows the unread count, nothing when all are read", () => {
  assert.equal(badgeText(0), "");
  assert.equal(badgeText(3), "3");
  assert.equal(badgeText(250), "99+");
  assert.equal(bellLabel(0), "Notifications");
  assert.equal(bellLabel(2), "Notifications, 2 unread");
});

test("a notification only ever opens a place inside the app", () => {
  assert.deepEqual(target({ website_id: 4, link: "#/websites/4/findings/abc" }), { id: 4, tab: "vulnerabilities" });
  assert.deepEqual(target({ website_id: 4, link: "https://elsewhere.example/" }), { id: 4, tab: null });
});

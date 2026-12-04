import test from "node:test";
import assert from "node:assert/strict";

import { apiError } from "../src/lib/api.js";
import { limitText } from "../src/lib/limits.js";

const scan = { code: "scan_limit", used: "You've used today's scan for this website.", next: "Next scan", available_at: "2026-12-06T00:00:00+00:00", upgrade: true, hint: "", message: "server words" };

test("the reset time is shown in the viewer's own zone", () => {
  const india = limitText(scan, "en-GB", "Asia/Kolkata");
  assert.match(india, /^You've used today's scan for this website\. Next scan available at 6 Dec.*05:30\. Upgrade for more\.$/);
  assert.match(limitText(scan, "en-GB", "UTC"), /00:00\./);
});

test("upgrade wording only where it helps, no time where waiting does not help", () => {
  assert.doesNotMatch(limitText({ ...scan, upgrade: false }), /Upgrade/);
  assert.equal(limitText({ used: "Your Free plan includes up to 5 websites.", next: "", available_at: null, upgrade: true }),
    "Your Free plan includes up to 5 websites. Upgrade for more.");
  assert.match(limitText({ used: "Too many failed attempts.", next: "Next try", available_at: scan.available_at, upgrade: false, hint: "You can also reset your password." }),
    /Next try available at .+\. You can also reset your password\.$/);
});

test("every API error for a limit carries that sentence, and nothing is added to it", () => {
  const error = apiError(429, scan, "3600");
  assert.equal(error.message, limitText(scan));
  assert.equal(error.code, "scan_limit");
  assert.equal(error.detail.upgrade, true);
  assert.equal(apiError(500, "Something broke").message, "Something broke");
});

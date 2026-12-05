import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { scanNowText } from "../src/lib/detect.js";

test("with the daily limits off the button says so, and says to wait during the gap", () => {
  assert.equal(scanNowText({ unlimited: true, allowed: true, test_target_remaining: null, remaining: 1, limit: 1 }), "Daily limit off (development)");
  assert.equal(scanNowText({ unlimited: true, allowed: false, reason: "limit_reached", test_target_remaining: null }), "Wait before the next scan.");
});

test("the banner shows only when the server says the limits are off", () => {
  const page = readFileSync(new URL("../src/Console.jsx", import.meta.url), "utf8");
  assert.match(page, /plan\?\.unlimited_scans && <div className="sw-dev-banner"[^>]*>Development mode: daily scan limits are off</);
});

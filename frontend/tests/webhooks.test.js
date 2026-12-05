import test from "node:test";
import assert from "node:assert/strict";

import { addressProblem, deliveryText } from "../src/lib/webhooks.js";

test("obvious address mistakes are caught before saving", () => {
  assert.match(addressProblem("generic", "http://a.example.com"), /https/);
  assert.match(addressProblem("slack", "https://a.example.com/x"), /Slack/);
  assert.equal(addressProblem("slack", "https://hooks.slack.com/services/a/b/c"), "");
  assert.equal(addressProblem("generic", " https://a.example.com/x "), "");
});

test("the log says what happened in plain words and never calls a failure delivered", () => {
  assert.equal(deliveryText({ status: "delivered" }), "Delivered");
  assert.equal(deliveryText({ status: "pending", attempts: 0 }), "Waiting to be sent");
  assert.match(deliveryText({ status: "pending", attempts: 2, error: "timed_out" }), /^Failed: no answer in time\. Trying again\.$/);
  assert.match(deliveryText({ status: "failed", attempts: 6, response_status: 302, error: "redirect_not_followed" }), /^Not delivered \(HTTP 302\).*redirect/);
});

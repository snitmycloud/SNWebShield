import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { authRoute } from "../src/lib/account.js";

const read = name => readFileSync(new URL(`../src/${name}`, import.meta.url), "utf8");

test("the link in the email opens the confirm page with its token", () => {
  assert.deepEqual(authRoute("/app/confirm-email-change", "?token=abc"), { mode: "confirm-email", token: "abc" });
});

test("opening the link changes nothing: a button has to be pressed", () => {
  const page = read("LoginPage.jsx");
  assert.match(page, /onClick=\{\(\) => answerEmailChange\(api\.confirmEmailChange\)\}/);
  assert.doesNotMatch(page, /useEffect\([^)]*\{[^}]*confirmEmailChange/);
});

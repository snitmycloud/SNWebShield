import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { authRoute } from "../src/lib/account.js";

const read = name => readFileSync(new URL(`../${name}`, import.meta.url), "utf8");

test("the emailed link opens the confirm page, and only a button deletes", () => {
  assert.deepEqual(authRoute("/app/confirm-delete-account", "?token=abc"), { mode: "confirm-delete", token: "abc" });
  const page = read("src/LoginPage.jsx");
  assert.match(page, /onClick=\{confirmDelete\}/);
  assert.doesNotMatch(page, /useEffect\([^)]*\{[^}]*confirmDeletion/);
});

test("the delete screen says there is no refund, how long the grace is and what is kept", () => {
  const screen = read("src/DeleteAccount.jsx");
  for (const words of [/not refunded/, /days to change your mind/, /cannot be undone/, /Invoices are kept/]) assert.match(screen, words);
});

test("an account waiting to be deleted sees only keep or sign out", () => {
  assert.match(read("src/App.jsx"), /if \(account\.delete_after\) \{\s*return <DeletionPending/);
});

test("the draft terms and privacy text say the same", () => {
  const legal = read("site/legal.js");
  for (const words of [/no refund/, /\[RETENTION – confirm with CA\]/, /one year/, /30 days/]) assert.match(legal, words);
});

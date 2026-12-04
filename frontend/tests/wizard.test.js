import test from "node:test";
import assert from "node:assert/strict";

import { readWizard, saveWizard, startWizard, wizardStep } from "../src/lib/wizard.js";

const verified = { id: 1, verification_status: "verified" };

test("the step follows what the server says; an unverified website never gets past step 2", () => {
  assert.equal(wizardStep(null), 1);
  assert.equal(wizardStep({ verification_status: "unverified" }, [{ status: "completed" }]), 2);
  assert.equal(wizardStep({ verification_status: "lost" }, [{ status: "completed" }]), 2);
  assert.equal(wizardStep(verified, []), 3);
  for (const status of ["queued", "running", "refused", "something_new"]) assert.equal(wizardStep(verified, [{ status }]), 3, status);
  for (const status of ["completed", "incomplete"]) assert.equal(wizardStep(verified, [{ status }]), 4, status);
});

test("the guide shows for a new account, resumes the website being set up, and stays closed once done", () => {
  assert.deepEqual(startWizard(null, []), { siteId: null });
  assert.equal(startWizard(null, [verified]), null);
  assert.deepEqual(startWizard(1, [verified]), { siteId: 1 });
  assert.deepEqual(startWizard(9, []), { siteId: null });      // that website was removed
  assert.equal(startWizard("done", []), null);
});

test("what is remembered is per account, and a broken storage is harmless", () => {
  const kept = new Map(), storage = { getItem: k => kept.get(k) ?? null, setItem: (k, v) => kept.set(k, v) };
  saveWizard(storage, 5, 12);
  assert.equal(readWizard(storage, 5), 12);
  assert.equal(readWizard(storage, 6), null);
  saveWizard(storage, 5, "done");
  assert.equal(readWizard(storage, 5), "done");
  const broken = { getItem() { throw new Error("no"); }, setItem() { throw new Error("no"); } };
  assert.equal(readWizard(broken, 5), null);
  saveWizard(broken, 5, "done");
});

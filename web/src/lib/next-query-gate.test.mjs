import { createLatestRequestGate } from "./next-query-gate.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("R3 overlapping polls: only the latest request may commit, even if the older one resolves later", () => {
  const gate = createLatestRequestGate();
  const first = gate.begin();
  const second = gate.begin();
  assert.equal(first(), false);
  assert.equal(second(), true);
  assert.equal(first(), false);
});

test("R3 dependency change/unmount invalidates pending requests and a new query gets a fresh token", () => {
  const gate = createLatestRequestGate();
  const beforeChange = gate.begin();
  assert.equal(beforeChange(), true);
  gate.invalidate();
  assert.equal(beforeChange(), false);
  const afterChange = gate.begin();
  assert.equal(afterChange(), true);
  gate.invalidate();
  assert.equal(afterChange(), false);
});

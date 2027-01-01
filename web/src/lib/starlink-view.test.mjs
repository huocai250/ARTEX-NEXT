import { groupStarRounds, outgoingStarLinks } from "./starlink-view.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("StarLink rounds preserve backend order and never synthesize nodes", () => {
  const nodes = [
    { id: "a", round: 2, started_at: "2026-01-01T00:00:02Z", kind: "stage" },
    { id: "b", round: 1, started_at: "2026-01-01T00:00:00Z", kind: "stage" },
    { id: "c", round: 1, started_at: "2026-01-01T00:00:00Z", kind: "tool" },
  ];
  const rounds = groupStarRounds(nodes);
  assert.deepEqual(
    rounds.map((r) => [r.round, r.nodes.map((n) => n.id)]),
    [
      [1, ["b", "c"]],
      [2, ["a"]],
    ],
  );
  assert.deepEqual(groupStarRounds([]), []);
});

test("StarLink adjacency keeps labels and tolerates missing endpoints", () => {
  const nodes = [{ id: "to", round: 1, started_at: "", kind: "tool" }];
  const links = outgoingStarLinks("from", [{ from: "from", to: "to", label: "生成计划" }], nodes);
  assert.equal(links[0].edge.label, "生成计划");
  assert.equal(links[0].target?.id, "to");
  assert.equal(outgoingStarLinks("from", [{ from: "from", to: "missing", label: "x" }], nodes)[0].target, undefined);
});

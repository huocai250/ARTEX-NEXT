import { fmtBytes } from "./format-bytes.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("file variant (attachment chips, capped at MB)", () => {
  assert.equal(fmtBytes(0), "0 B");
  assert.equal(fmtBytes(512), "512 B");
  assert.equal(fmtBytes(1024), "1.0 KB");
  assert.equal(fmtBytes(1536), "1.5 KB");
  assert.equal(fmtBytes(1 << 20), "1.0 MB");
  assert.equal(fmtBytes(3 * (1 << 30)), "3072.0 MB");
});

test("memory variant (sandbox, GiB with 2 decimals)", () => {
  assert.equal(fmtBytes(undefined, "memory"), "0 B");
  assert.equal(fmtBytes(0, "memory"), "0 B");
  assert.equal(fmtBytes(2048, "memory"), "2.0 KiB");
  assert.equal(fmtBytes(5 * (1 << 20), "memory"), "5.0 MiB");
  assert.equal(fmtBytes(1.5 * (1 << 30), "memory"), "1.50 GiB");
});

test("traffic variant (up to GB)", () => {
  assert.equal(fmtBytes(0, "traffic"), "0 B");
  assert.equal(fmtBytes(1024, "traffic"), "1.0 KB");
  assert.equal(fmtBytes(2 * (1 << 30), "traffic"), "2.0 GB");
});

test("asset variant (unknown rendered as dash)", () => {
  assert.equal(fmtBytes(null, "asset"), "—");
  assert.equal(fmtBytes(undefined, "asset"), "—");
  assert.equal(fmtBytes(0, "asset"), "—");
  assert.equal(fmtBytes(512, "asset"), "512 B");
  assert.equal(fmtBytes(1 << 20, "asset"), "1.0 MB");
});

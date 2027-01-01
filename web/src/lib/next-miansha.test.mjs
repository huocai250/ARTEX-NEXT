import { MIANSHA_MAX_UPLOAD_BYTES, validateMianshaUploadSize } from "./next-miansha.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("R2 Miansha upload rejects empty files before sending an empty base64 payload", () => {
  assert.equal(validateMianshaUploadSize(0), "empty");
  assert.equal(validateMianshaUploadSize(-1), "empty");
});

test("R2 Miansha upload enforces the backend 16 MiB decoded limit and accepts the boundary", () => {
  assert.equal(MIANSHA_MAX_UPLOAD_BYTES, 16 * 1024 * 1024);
  assert.equal(validateMianshaUploadSize(1), null);
  assert.equal(validateMianshaUploadSize(MIANSHA_MAX_UPLOAD_BYTES), null);
  assert.equal(validateMianshaUploadSize(MIANSHA_MAX_UPLOAD_BYTES + 1), "too_large");
  assert.equal(validateMianshaUploadSize(Number.POSITIVE_INFINITY), "empty");
});

import {
  formatLlmCustomHeaders,
  formatLlmNumber,
  parseLlmCustomHeaders,
  parseLlmMapping,
  parseLlmNonNegativeDecimal,
  parseLlmNonNegativeInteger,
} from "./next-llm-config.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("R17 custom headers with commas and backslashes survive backend → editor → backend", () => {
  const backend = {
    Accept: "application/json, text/plain; q=0.9",
    "X-Windows-Path": "C:\\gateway\\headers",
    "X-Escaped-Punctuation": "a\\,b\\\\,c",
    "X-Tenant": "env:TENANT",
  };
  const editorText = formatLlmCustomHeaders(backend);
  assert.deepEqual(parseLlmCustomHeaders(editorText), backend);
  assert.equal(formatLlmCustomHeaders(parseLlmCustomHeaders(editorText)), editorText);
});

test("R17 escaped comma stays in one value while unescaped commas still separate headers", () => {
  assert.deepEqual(parseLlmCustomHeaders("Accept=text/html\\, application/xhtml+xml, X-Tag=one, X-Other=two"), {
    Accept: "text/html, application/xhtml+xml",
    "X-Tag": "one",
    "X-Other": "two",
  });
  // 未配对的普通反斜杠是字面量，不会吞掉后面的字符。
  assert.deepEqual(parseLlmCustomHeaders("X-Path=C:\\logs\\app"), { "X-Path": "C:\\logs\\app" });
  assert.throws(() => parseLlmCustomHeaders("Accept=a\\,b, X-Bad"), /X-Bad/);
});

test("R1 custom headers accept env refs, literal values and empty input", () => {
  assert.equal(parseLlmCustomHeaders("  "), undefined);
  assert.deepEqual(parseLlmCustomHeaders("X-Tenant=env:TENANT, X-Gateway-Tag=gw1"), {
    "X-Tenant": "env:TENANT",
    "X-Gateway-Tag": "gw1",
  });
});

test("R1 custom headers reject missing equals instead of truncating the name", () => {
  assert.throws(() => parseLlmCustomHeaders("X-Trace"), /缺少名称或等号/);
  assert.throws(() => parseLlmCustomHeaders("=value"), /缺少名称或等号/);
  assert.throws(() => parseLlmCustomHeaders("X-Ok=1,X-Broken"), /X-Broken/);
});

test("R1 custom headers reject empty names, CRLF, empty values and case-insensitive duplicates", () => {
  for (const bad of ["=x", "Bad Name=x", "X-Empty=", "X-Test=a\r\nInjected: b"]) {
    assert.throws(() => parseLlmCustomHeaders(bad), /自定义请求头/);
  }
  assert.throws(() => parseLlmCustomHeaders("X-Token=a, x-token=b"), /重复/);
  // 名称大小写不同但值相同也不允许；不同名称可共存。
  assert.deepEqual(parseLlmCustomHeaders("X-A=1,X-B=2"), { "X-A": "1", "X-B": "2" });
});

test("R1 mapping accepts only a JSON object, not silent null/array/scalar", () => {
  assert.equal(parseLlmMapping("  "), undefined);
  assert.deepEqual(parseLlmMapping('{"model":"data[0].id"}'), { model: "data[0].id" });
  for (const bad of ["{broken", "[]", "null", '"text"', "42"]) {
    assert.throws(() => parseLlmMapping(bad), /字段映射/);
  }
});

test("R4 LLM numeric round-trip keeps explicit zero and rejects truncated/partial input", () => {
  assert.equal(formatLlmNumber(0), "0");
  assert.equal(formatLlmNumber(0.25), "0.25");
  assert.equal(formatLlmNumber(Number.NaN), "");
  assert.equal(parseLlmNonNegativeInteger("0"), 0);
  assert.equal(parseLlmNonNegativeInteger(" 120 "), 120);
  assert.equal(parseLlmNonNegativeInteger(""), undefined);
  for (const bad of ["-1", "1.5", "12abc", "0x10", "NaN", "Infinity", "1e3"]) {
    assert.throws(() => parseLlmNonNegativeInteger(bad), /非负整数/);
  }
  assert.equal(parseLlmNonNegativeDecimal("0"), 0);
  assert.equal(parseLlmNonNegativeDecimal(" 0.125 "), 0.125);
  assert.equal(parseLlmNonNegativeDecimal("1e-3"), 0.001);
  assert.equal(parseLlmNonNegativeDecimal(""), undefined);
  for (const bad of ["-0.1", "1.5abc", "0x10", "NaN", "Infinity", "1,5"]) {
    assert.throws(() => parseLlmNonNegativeDecimal(bad), /非负数字/);
  }
});

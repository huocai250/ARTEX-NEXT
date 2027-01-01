// LLM 管理页的配置文本 → 后端结构。格式错误必须显式报错，不能静默丢弃后回写空配置。
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const HEADER_VALUE = /^[\x20-\x7E]+$/;

/**
 * 将后端自定义请求头还原为可编辑文本。HTTP 头值可以合法包含逗号和反斜杠，
 * 因此逗号分隔列表必须转义这两个字符，否则再次保存会被误拆成新的请求头。
 */
export function formatLlmCustomHeaders(headers: Record<string, unknown>): string {
  return Object.entries(headers)
    .map(([name, value]) => {
      let text = "";
      if (typeof value === "string") text = value;
      else if (value != null) text = String(value);
      return `${name}=${text.replace(/\\/g, "\\\\").replace(/,/g, "\\,")}`;
    })
    .join(", ");
}

/** 只把未转义的逗号视为分隔符，并还原值里的 `\,` 与 `\\`。 */
function splitLlmHeaderItems(text: string): string[] {
  const items: string[] = [];
  let current = "";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "\\" && i + 1 < text.length && (text[i + 1] === "," || text[i + 1] === "\\")) {
      current += text[i + 1];
      i++;
    } else if (ch === ",") {
      items.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  items.push(current);
  return items;
}

/**
 * 解析 `X-Name=value` 逗号列表。请求头名大小写不敏感，重复项拒绝而不是后者覆盖前者。
 * 值支持后端约定的 env:/keyring: 引用及不含换行的可见 ASCII 字面量；
 * 字面量里的逗号、反斜杠分别写作 `\,`、`\\`。
 */
export function parseLlmCustomHeaders(text: string): Record<string, string> | undefined {
  const out: Record<string, string> = {};
  const seen = new Set<string>();
  for (const item of splitLlmHeaderItems(text)) {
    const raw = item.trim();
    if (!raw) continue;
    const i = raw.indexOf("=");
    if (i < 1) {
      throw new Error(`自定义请求头“${raw}”缺少名称或等号，应为 X-Name=值`);
    }
    const name = raw.slice(0, i).trim();
    const value = raw.slice(i + 1).trim();
    if (!HEADER_NAME.test(name)) {
      throw new Error(`自定义请求头名称“${name}”不合法`);
    }
    if (!HEADER_VALUE.test(value)) {
      throw new Error(`自定义请求头“${name}”的值不能为空，且只能包含单行可见 ASCII 字符`);
    }
    const lower = name.toLowerCase();
    if (seen.has(lower)) {
      throw new Error(`自定义请求头“${name}”重复（请求头名称不区分大小写）`);
    }
    seen.add(lower);
    out[name] = value;
  }
  return Object.keys(out).length ? out : undefined;
}

/** 解析 provider mapping JSON；空串表示未配置，非法 JSON 或非对象必须报错。 */
export function parseLlmMapping(text: string): Record<string, unknown> | undefined {
  const raw = text.trim();
  if (!raw) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    throw new Error(`Provider 字段映射不是合法 JSON：${e instanceof Error ? e.message : String(e)}`);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error('Provider 字段映射必须是 JSON 对象，例如 {"model":"data[0].id"}');
  }
  return parsed as Record<string, unknown>;
}

/** 后端数值回显：有限数字（包括显式 0）必须保留，不能被当成“未填写”。 */
export function formatLlmNumber(value: unknown): string {
  return typeof value === "number" && Number.isFinite(value) ? String(value) : "";
}

const NON_NEGATIVE_INTEGER = /^\d+$/;
const NON_NEGATIVE_DECIMAL = /^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

/** 超时、重试、并发、上下文长度：空白表示未设置，其余必须是完整非负整数。 */
export function parseLlmNonNegativeInteger(text: string): number | undefined {
  const raw = text.trim();
  if (!raw) return undefined;
  const value = Number(raw);
  if (!NON_NEGATIVE_INTEGER.test(raw) || !Number.isSafeInteger(value)) {
    throw new Error(`“${text}”不是有效的非负整数`);
  }
  return value;
}

/**
 * 价格等非负小数：空白返回 undefined（调用方决定默认值），
 * 拒绝负数、NaN/Infinity、十六进制以及 "1.5abc" 这类被 parseFloat 截断的输入。
 */
export function parseLlmNonNegativeDecimal(text: string): number | undefined {
  const raw = text.trim();
  if (!raw) return undefined;
  const value = Number(raw);
  if (!NON_NEGATIVE_DECIMAL.test(raw) || !Number.isFinite(value)) {
    throw new Error(`“${text}”不是有效的非负数字`);
  }
  return value;
}

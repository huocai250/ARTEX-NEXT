// fmtBytes is the single shared byte-size formatter (previously copy-pasted
// into 11 components). The variants preserve each call site's existing units
// and empty-value rendering instead of silently changing the UI:
//   "file"    attachment chips / upload manifest: B / KB / MB (capped at MB)
//   "memory"  sandbox memory: B / KiB / MiB / GiB, GiB with 2 decimals
//   "traffic" traffic counters: B / KB / MB / GB
//   "asset"   asset content-length: B / KB / MB, unknown rendered as "—"
export type FmtBytesVariant = "file" | "memory" | "traffic" | "asset";

const VARIANTS: Record<FmtBytesVariant, { units: readonly string[]; empty: string }> = {
  file: { units: ["B", "KB", "MB"], empty: "0 B" },
  memory: { units: ["B", "KiB", "MiB", "GiB"], empty: "0 B" },
  traffic: { units: ["B", "KB", "MB", "GB"], empty: "0 B" },
  asset: { units: ["B", "KB", "MB"], empty: "—" },
};

export function fmtBytes(n: number | null | undefined, variant: FmtBytesVariant = "file"): string {
  const { units, empty } = VARIANTS[variant];
  if (n == null || !Number.isFinite(n) || n <= 0) {
    // "file" historically rendered 0/negatives verbatim ("0 B", "-5 B").
    if (variant === "file" && n != null && Number.isFinite(n)) return `${n} B`;
    return empty;
  }
  let value = n;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  if (index === 0) return `${value} ${units[0]}`;
  const decimals = variant === "memory" && index === units.length - 1 ? 2 : 1;
  return `${value.toFixed(decimals)} ${units[index]}`;
}

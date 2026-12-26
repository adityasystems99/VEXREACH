export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function humanize(value: string | null | undefined): string {
  if (!value) return "—";
  return value.replace(/_/g, " ");
}

/** First value of a Next.js searchParams entry. */
export function first(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

export function toOffset(value: string | string[] | undefined): number {
  const n = Number.parseInt(first(value) ?? "0", 10);
  return Number.isFinite(n) && n >= 0 && n <= 1_000_000 ? n : 0;
}

/** Keep a filter value only if it is one of the allowed options. */
export function pick<T extends string>(
  value: string | string[] | undefined,
  allowed: readonly T[],
): T | undefined {
  const v = first(value);
  return v && (allowed as readonly string[]).includes(v) ? (v as T) : undefined;
}

// Date and time formatting uses English (en-US) only.
export function getDateLocale(): string {
  return "en-US";
}

export type DateTimeFormatPreset = "short" | "seconds" | "full" | "compact" | "locale";

const DATE_TIME_OPTIONS: Record<Exclude<DateTimeFormatPreset, "locale">, Intl.DateTimeFormatOptions> = {
  short: { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" },
  seconds: { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" },
  full: { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" },
  compact: { year: "2-digit", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" },
};

export function formatDateTime(
  ts: string | number | undefined | null,
  preset: DateTimeFormatPreset = "short",
  fallback = "—",
): string {
  if (ts === undefined || ts === null || ts === "") return fallback;
  const date = new Date(ts);
  if (preset === "locale") return date.toLocaleString(getDateLocale());
  return date.toLocaleString(getDateLocale(), DATE_TIME_OPTIONS[preset]);
}

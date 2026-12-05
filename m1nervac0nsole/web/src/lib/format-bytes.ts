const UNITS = ["B", "KB", "MB", "GB"] as const;

// formatBytes renders a human file size. The unit steps up as soon as the
// rounded value would print 1024.0, so 1048575 bytes is "1.0 MB", not "1024.0 KB".
export function formatBytes(n: number): string {
  let unit = 0;
  let value = n;
  while (unit < UNITS.length - 1 && Number(value.toFixed(1)) >= 1024) {
    value /= 1024;
    unit++;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${UNITS[unit]}`;
}

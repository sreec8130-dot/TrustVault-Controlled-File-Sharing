/**
 * Formats a Date into the YYYY-MM-DDTHH:mm format expected by <input type="datetime-local">
 * using the user's local timezone.
 */
export function toLocalDateTimeInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

/**
 * Converts a local <input type="datetime-local"> value into a UTC ISO-8601 string,
 * returning null if empty/invalid or if the timestamp is not in the future.
 */
export function parseFutureLocalDateTimeToUtcIso(
  localValue: string
): { ok: true; iso: string } | { ok: false; error: string } {
  const trimmed = localValue.trim();
  if (!trimmed) {
    return { ok: false, error: "Please select an expiration date and time." };
  }
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    return { ok: false, error: "Invalid expiration date and time." };
  }
  if (parsed.getTime() <= Date.now()) {
    return { ok: false, error: "Expiration date and time must be in the future." };
  }
  return { ok: true, iso: parsed.toISOString() };
}

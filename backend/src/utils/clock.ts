let clockProvider: () => Date = () => new Date();

/**
 * Returns current server UTC timestamp.
 * Tests may override via setClockForTests() to verify expiration deterministically without sleeps.
 */
export function nowUtc(): Date {
  return clockProvider();
}

export function setClockForTests(provider: (() => Date) | null): void {
  clockProvider = provider ?? (() => new Date());
}

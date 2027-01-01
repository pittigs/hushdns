/** Longest bypass an admin can grant in minutes (7 days); same limit as the server. */
export const MAX_BYPASS_MINUTES = 10080;

export const INVALID_DURATION_MESSAGE =
  'Bitte eine Dauer in ganzen Minuten zwischen 1 und 10080 (7 Tage) angeben.';

export function isValidBypassDuration(minutes: number): boolean {
  return Number.isInteger(minutes) && minutes >= 1 && minutes <= MAX_BYPASS_MINUTES;
}

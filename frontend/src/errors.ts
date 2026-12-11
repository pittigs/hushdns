import { HttpError } from './api';

export const RATE_LIMIT_MESSAGE = 'Zu viele Anfragen. Bitte kurz warten und erneut versuchen.';
export const UNREACHABLE_MESSAGE = 'Server nicht erreichbar.';

/** Pull a human readable message out of an error body (`{"error": ...}`, `{"message": ...}` or plain text). */
export function extractErrorMessage(err: unknown, fallback: string): string {
  if (!(err instanceof Error) || !err.message) return fallback;
  // An empty response body leaves only the generic "HTTP <status>" text, which
  // is not a user-facing message: use the caller's German fallback instead.
  if (/^HTTP \d{3}$/.test(err.message)) return fallback;
  try {
    const parsed: unknown = JSON.parse(err.message);
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'error' in parsed &&
      typeof (parsed as { error: unknown }).error === 'string'
    ) {
      return (parsed as { error: string }).error;
    }
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'message' in parsed &&
      typeof (parsed as { message: unknown }).message === 'string'
    ) {
      return (parsed as { message: string }).message;
    }
  } catch {
    // Plain text error body
  }
  return err.message;
}

/**
 * Turn any API error into a German, user facing message.
 * - 429 → fixed rate-limit message
 * - network failure → "<fallback>: Server nicht erreichbar."
 * - HttpError with a body → "<fallback>: <server message>"
 * - anything else → fallback
 * 401 (`UnauthorizedError`) must be handled by the caller as session expiry.
 */
export function describeApiError(err: unknown, fallback: string): string {
  if (err instanceof HttpError) {
    if (err.status === 429) return RATE_LIMIT_MESSAGE;
    const detail = extractErrorMessage(err, '');
    if (!detail || detail === `HTTP ${err.status}`) return fallback;
    return `${fallback.replace(/\.$/, '')}: ${detail}`;
  }
  if (err instanceof TypeError) {
    return `${fallback.replace(/\.$/, '')}: ${UNREACHABLE_MESSAGE}`;
  }
  return fallback;
}

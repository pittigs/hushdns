import { describe, expect, it } from 'vitest';
import { HttpError } from './api';
import { describeApiError, extractErrorMessage, RATE_LIMIT_MESSAGE } from './errors';

describe('extractErrorMessage', () => {
  it('reads {"error"} and {"message"} JSON bodies and plain text', () => {
    expect(extractErrorMessage(new HttpError(400, '{"error":"bad"}'), 'x')).toBe('bad');
    expect(extractErrorMessage(new HttpError(400, '{"message":"msg"}'), 'x')).toBe('msg');
    expect(extractErrorMessage(new HttpError(400, 'plain'), 'x')).toBe('plain');
    expect(extractErrorMessage('nope', 'fallback')).toBe('fallback');
  });

  it('treats an empty body ("HTTP <status>") as no message', () => {
    expect(extractErrorMessage(new HttpError(400, 'HTTP 400'), 'Zu kurz.')).toBe('Zu kurz.');
  });
});

describe('describeApiError', () => {
  it('uses the rate limit message for 429', () => {
    expect(describeApiError(new HttpError(429, 'slow down'), 'X.')).toBe(RATE_LIMIT_MESSAGE);
  });

  it('appends server detail to the German fallback', () => {
    expect(
      describeApiError(new HttpError(400, '{"error":"invalid domain"}'), 'Ungültige Domain')
    ).toBe('Ungültige Domain: invalid domain');
  });

  it('uses only the fallback when the body is empty', () => {
    expect(describeApiError(new HttpError(500, 'HTTP 500'), 'Fehler.')).toBe('Fehler.');
  });

  it('reports network failures as unreachable', () => {
    expect(describeApiError(new TypeError('Failed to fetch'), 'Laden fehlgeschlagen.')).toBe(
      'Laden fehlgeschlagen: Server nicht erreichbar.'
    );
  });
});

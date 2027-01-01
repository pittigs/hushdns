import { afterEach, describe, expect, it, vi } from 'vitest';
import { api, HttpError, UnauthorizedError } from './api';
import { mockResponse } from './test/fetchMock';

function stubFetch(status: number, body: unknown = {}) {
  const fn = vi.fn(async () => mockResponse({ status, body }));
  vi.stubGlobal('fetch', fn);
  return fn;
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('apiFetch error handling', () => {
  it('throws UnauthorizedError on 401', async () => {
    stubFetch(401, 'nope');
    await expect(api.getStats()).rejects.toBeInstanceOf(UnauthorizedError);
  });

  it('throws HttpError carrying status and body text for other non-2xx responses', async () => {
    stubFetch(429, 'Too many attempts');
    const err = await api.loginAdmin('pw').catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HttpError);
    expect((err as HttpError).status).toBe(429);
    expect((err as HttpError).message).toBe('Too many attempts');
  });

  it('falls back to "HTTP <status>" when the body is empty', async () => {
    stubFetch(500, '');
    const err = await api.getRules().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HttpError);
    expect((err as HttpError).message).toBe('HTTP 500');
  });

  it('exposes Retry-After in seconds, or null without the header', async () => {
    const get = async (headers?: Record<string, string>) => {
      vi.stubGlobal('fetch', async () => mockResponse({ status: 429, body: '', headers }));
      return (await api.getRules().catch((e: unknown) => e)) as HttpError;
    };
    expect((await get({ 'Retry-After': '90' })).retryAfter).toBe(90);
    expect((await get()).retryAfter).toBeNull();
  });

  it('returns parsed JSON on success and sends same-origin credentials', async () => {
    const fn = stubFetch(200, { configured: true, authenticated: false });
    await expect(api.getAuthStatus()).resolves.toEqual({ configured: true, authenticated: false });
    expect(fn).toHaveBeenCalledWith(
      '/api/auth/status',
      expect.objectContaining({ credentials: 'same-origin' })
    );
  });
});

describe('api.setupAdmin', () => {
  it('posts the password and a trimmed setup_token', async () => {
    const fn = stubFetch(200, { ok: true, message: 'ok' });
    await api.setupAdmin('secret123', '  abc-token \n');
    expect(fn).toHaveBeenCalledTimes(1);
    const [url, init] = fn.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe('/api/auth/setup');
    expect(init.method).toBe('POST');
    expect(JSON.parse(init.body as string)).toEqual({
      password: 'secret123',
      setup_token: 'abc-token',
    });
  });
});

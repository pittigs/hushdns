import { vi } from 'vitest';

export interface MockResponseInit {
  status?: number;
  body?: unknown;
  headers?: Record<string, string>;
}

/** Fixed response, or a function that may answer later (to test slow responses). */
export type MockRoute =
  | MockResponseInit
  | ((url: string, init?: RequestInit) => MockResponseInit | Promise<MockResponseInit>);

/** Build a minimal `Response`-like object for the fetch mock. */
export function mockResponse({ status = 200, body = {}, headers }: MockResponseInit = {}): Response {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers(headers),
    json: async () => (typeof body === 'string' ? JSON.parse(body) : body),
    text: async () => text,
  } as unknown as Response;
}

/**
 * Install a `fetch` mock that resolves by URL (and optionally method).
 * Keys are matched as `"METHOD /path"` first, then `"/path"` (query string stripped).
 * Unmatched requests resolve to an empty JSON object.
 */
export function installFetchRoutes(
  routes: Record<string, MockRoute>
) {
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input.toString();
    const path = url.split('?')[0];
    const method = (init?.method ?? 'GET').toUpperCase();
    const route = routes[`${method} ${path}`] ?? routes[path];
    if (!route) return mockResponse({ body: {} });
    return mockResponse(typeof route === 'function' ? await route(url, init) : route);
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

export class UnauthorizedError extends Error {
  constructor(message = 'Nicht angemeldet') {
    super(message);
    this.name = 'UnauthorizedError';
  }
}

/** Non-2xx response that is not a 401; carries the HTTP status for callers. */
export class HttpError extends Error {
  readonly status: number;
  /** Seconds from the `Retry-After` header; null if the server did not send one. */
  readonly retryAfter: number | null;
  constructor(status: number, message: string, retryAfter: number | null = null) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

/** Null only without a header; an unreadable value still counts as "sent" (0 s). */
function parseRetryAfter(header: string | null): number | null {
  if (header === null) return null;
  const seconds = Number(header);
  return Number.isFinite(seconds) ? Math.max(0, seconds) : 0;
}

export interface DomainCount {
  domain: string;
  count: number;
}

export interface ClientCount {
  client_ip: string;
  count: number;
}

export interface TimelineBucket {
  hour: string;
  total: number;
  blocked: number;
}

export interface DashboardStats {
  total_queries: number;
  blocked_queries: number;
  bypassed_queries: number;
  cached_queries: number;
  forwarded_queries: number;
  local_queries: number;
  error_queries: number;
  block_rate: number;
  avg_latency_ms: number;
  top_blocked: DomainCount[];
  top_allowed: DomainCount[];
  top_clients: ClientCount[];
  timeline: TimelineBucket[];
  blocked_rules_count: number;
  allowed_rules_count: number;
  cache_entries: number;
  blocking_paused: boolean;
  upstreams: string[];
  pending_requests_count: number;
  active_bypasses_count: number;
}

export interface QueryRecord {
  id?: number;
  timestamp: string;
  client_ip: string;
  client_mac?: string | null;
  domain: string;
  query_type: string;
  status: 'blocked' | 'bypassed' | 'cached' | 'forwarded' | 'local' | 'error';
  upstream: string | null;
  latency_ms: number;
}

export interface CustomRule {
  id: number;
  domain: string;
  rule_type: 'block' | 'allow';
  created_at: string;
}

export interface BlocklistRecord {
  id: number;
  name: string;
  url: string;
  enabled: boolean;
  rule_count: number;
  last_updated: string | null;
}

export interface ListActionResult {
  ok: boolean;
  message: string;
  /** Names of lists whose download failed. Missing on older servers: treat as unknown. */
  failed?: string[];
}

export interface AuthStatus {
  configured: boolean;
  authenticated: boolean;
}

export interface ClientBypass {
  id: number;
  client_ip: string | null;
  client_mac: string | null;
  device_name: string | null;
  reason: string | null;
  created_by: string;
  created_at: string;
  expires_at: string | null;
}

export interface BypassRequest {
  id: number;
  client_ip: string;
  client_mac: string | null;
  /**
   * true = MAC was resolved from the server's ARP table, false = typed in by the client.
   * Missing on older servers: treat as unknown.
   */
  mac_verified?: boolean;
  device_name: string | null;
  reason: string | null;
  duration_minutes: number;
  status: 'pending' | 'approved' | 'rejected';
  created_at: string;
  decided_at: string | null;
  admin_note: string | null;
}

export interface PublicMeResponse {
  client_ip: string;
  client_mac: string | null;
  global_paused: boolean;
  active_bypass: ClientBypass | null;
  recent_requests: BypassRequest[];
}

export interface KnownClient {
  client_ip: string;
  client_mac: string | null;
  query_count: number;
  active_bypass: ClientBypass | null;
}

export interface LocalDnsRecord {
  id: number;
  domain: string;
  record_type: 'A' | 'AAAA';
  value: string;
  ttl: number;
  created_at: string;
}

export interface UpstreamTestResult {
  ok: boolean;
  upstream: string;
  latency_ms: number;
  answers: string[];
  error: string | null;
}

async function apiFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: 'same-origin',
    ...init,
  });
  if (res.status === 401) {
    throw new UnauthorizedError();
  }
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new HttpError(
      res.status,
      text || `HTTP ${res.status}`,
      parseRetryAfter(res.headers.get('Retry-After'))
    );
  }
  return res.json() as Promise<T>;
}

export const api = {
  // Auth
  getAuthStatus(): Promise<AuthStatus> {
    return apiFetch('/api/auth/status');
  },

  setupAdmin(password: string, setupToken: string): Promise<{ ok: boolean; message: string }> {
    return apiFetch('/api/auth/setup', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password, setup_token: setupToken.trim() }),
    });
  },

  loginAdmin(password: string): Promise<{ ok: boolean; message: string }> {
    return apiFetch('/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
  },

  logoutAdmin(): Promise<{ ok: boolean; message: string }> {
    return apiFetch('/api/auth/logout', { method: 'POST' });
  },

  /**
   * Change the admin password. 403 = wrong current password, 400 = new password
   * too short, 429 = too many attempts. The server rotates the session cookie on success.
   */
  changeAdminPassword(
    currentPassword: string,
    newPassword: string
  ): Promise<{ ok: boolean; message: string }> {
    return apiFetch('/api/admin/password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
    });
  },

  // Public User Portal
  getPublicMe(): Promise<PublicMeResponse> {
    return apiFetch('/api/public/me');
  },

  createPublicBypassRequest(payload: {
    duration_minutes: number;
    reason?: string;
    device_name?: string;
    client_mac?: string;
  }): Promise<BypassRequest> {
    return apiFetch('/api/public/bypass-requests', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  // Admin Dashboard & DNS
  getStats(): Promise<DashboardStats> {
    return apiFetch('/api/stats');
  },

  setPause(paused: boolean): Promise<void> {
    return apiFetch('/api/pause', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ paused }),
    }).then(() => undefined);
  },

  getQueries(
    limit = 100,
    search = '',
    status = 'all',
    signal?: AbortSignal
  ): Promise<QueryRecord[]> {
    const params = new URLSearchParams({ limit: String(limit) });
    if (search) params.set('search', search);
    if (status && status !== 'all') params.set('status', status);
    return apiFetch(`/api/queries?${params}`, { signal });
  },

  getRules(): Promise<CustomRule[]> {
    return apiFetch('/api/rules');
  },

  addRule(domain: string, rule_type: 'block' | 'allow'): Promise<void> {
    return apiFetch('/api/rules', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, rule_type }),
    }).then(() => undefined);
  },

  deleteRule(domain: string): Promise<void> {
    return apiFetch(`/api/rules/${encodeURIComponent(domain)}`, {
      method: 'DELETE',
    }).then(() => undefined);
  },

  getLists(): Promise<BlocklistRecord[]> {
    return apiFetch('/api/lists');
  },

  addList(name: string, url: string): Promise<ListActionResult> {
    return apiFetch('/api/lists', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, url }),
    });
  },

  toggleList(id: number, enabled: boolean): Promise<void> {
    return apiFetch(`/api/lists/${id}/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    }).then(() => undefined);
  },

  deleteList(id: number): Promise<void> {
    return apiFetch(`/api/lists/${id}`, { method: 'DELETE' }).then(() => undefined);
  },

  refreshLists(): Promise<ListActionResult> {
    return apiFetch('/api/lists/refresh', { method: 'POST' });
  },

  // Admin Clients & Bypasses
  getKnownClients(): Promise<KnownClient[]> {
    return apiFetch('/api/admin/clients');
  },

  getBypassRequests(): Promise<BypassRequest[]> {
    return apiFetch('/api/admin/bypass-requests');
  },

  approveBypassRequest(
    id: number,
    payload: { duration_minutes?: number; admin_note?: string }
  ): Promise<ClientBypass> {
    return apiFetch(`/api/admin/bypass-requests/${id}/approve`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  rejectBypassRequest(id: number, admin_note?: string): Promise<void> {
    return apiFetch(`/api/admin/bypass-requests/${id}/reject`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ admin_note }),
    }).then(() => undefined);
  },

  getActiveBypasses(): Promise<ClientBypass[]> {
    return apiFetch('/api/admin/bypasses');
  },

  createAdminBypass(payload: {
    client_ip?: string;
    client_mac?: string;
    device_name?: string;
    reason?: string;
    duration_minutes?: number | null;
  }): Promise<ClientBypass> {
    return apiFetch('/api/admin/bypasses', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  revokeBypass(id: number): Promise<void> {
    return apiFetch(`/api/admin/bypasses/${id}`, {
      method: 'DELETE',
    }).then(() => undefined);
  },

  // Admin Local DNS & Upstream Settings
  getLocalDns(): Promise<LocalDnsRecord[]> {
    return apiFetch('/api/admin/local-dns');
  },

  addLocalDns(payload: {
    domain: string;
    record_type: 'A' | 'AAAA';
    value: string;
    ttl?: number;
  }): Promise<LocalDnsRecord> {
    return apiFetch('/api/admin/local-dns', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
  },

  deleteLocalDns(id: number): Promise<{ ok: boolean; message: string }> {
    return apiFetch(`/api/admin/local-dns/${id}`, {
      method: 'DELETE',
    });
  },

  getUpstreams(): Promise<{ upstreams: string[] }> {
    return apiFetch('/api/admin/upstreams');
  },

  saveUpstreams(upstreams: string[]): Promise<{ ok: boolean; upstreams: string[] }> {
    return apiFetch('/api/admin/upstreams', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ upstreams }),
    });
  },

  testUpstream(upstream: string): Promise<UpstreamTestResult> {
    return apiFetch('/api/admin/upstreams/test', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ upstream }),
    });
  },
};

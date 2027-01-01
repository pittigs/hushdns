import { vi } from 'vitest';
import type {
  BlocklistRecord,
  BypassRequest,
  ClientBypass,
  CustomRule,
  DashboardStats,
  KnownClient,
  LocalDnsRecord,
  QueryRecord,
} from '../api';
import { installFetchRoutes, MockResponseInit, MockRoute } from './fetchMock';

export const stats: DashboardStats = {
  total_queries: 1234,
  blocked_queries: 200,
  bypassed_queries: 0,
  cached_queries: 300,
  forwarded_queries: 700,
  local_queries: 30,
  error_queries: 4,
  block_rate: 16.2,
  avg_latency_ms: 12.5,
  top_blocked: [{ domain: 'ads.example.com', count: 50 }],
  top_allowed: [{ domain: 'example.org', count: 80 }],
  top_clients: [{ client_ip: '192.168.1.20', count: 90 }],
  timeline: [
    { hour: '2026-12-11T10:00:00Z', total: 10, blocked: 2 },
    { hour: '2026-12-11T11:00:00Z', total: 20, blocked: 5 },
  ],
  blocked_rules_count: 5000,
  allowed_rules_count: 3,
  cache_entries: 42,
  blocking_paused: false,
  upstreams: ['https://doh.dns.sb/dns-query'],
  pending_requests_count: 1,
  active_bypasses_count: 1,
};

export const queries: QueryRecord[] = [
  {
    id: 1,
    timestamp: '2026-12-11T11:00:00Z',
    client_ip: '192.168.1.20',
    client_mac: 'aa:bb:cc:dd:ee:ff',
    domain: 'tracker.example.net',
    query_type: 'A',
    status: 'blocked',
    upstream: null,
    latency_ms: 0.4,
  },
];

export const rules: CustomRule[] = [
  { id: 1, domain: 'bad.example.com', rule_type: 'block', created_at: '2026-12-01T00:00:00Z' },
];

export const lists: BlocklistRecord[] = [
  {
    id: 1,
    name: 'StevenBlack',
    url: 'https://example.com/hosts',
    enabled: true,
    rule_count: 5000,
    last_updated: '2026-12-10T00:00:00Z',
  },
];

export const bypassRequests: BypassRequest[] = [
  {
    id: 7,
    client_ip: '192.168.1.50',
    client_mac: '11:22:33:44:55:66',
    device_name: 'Tablet',
    reason: 'Hausaufgaben',
    duration_minutes: 30,
    status: 'pending',
    created_at: '2026-12-11T10:00:00Z',
    decided_at: null,
    admin_note: null,
  },
  {
    id: 6,
    client_ip: '192.168.1.51',
    client_mac: null,
    device_name: null,
    reason: null,
    duration_minutes: 15,
    status: 'approved',
    created_at: '2026-12-10T10:00:00Z',
    decided_at: '2026-12-10T10:05:00Z',
    admin_note: null,
  },
];

export const activeBypasses: ClientBypass[] = [
  {
    id: 3,
    client_ip: '192.168.1.60',
    client_mac: null,
    device_name: 'Laptop',
    reason: 'Update',
    created_by: 'admin',
    created_at: '2026-12-11T10:00:00Z',
    expires_at: null,
  },
];

export const knownClients: KnownClient[] = [
  {
    client_ip: '192.168.1.20',
    client_mac: 'aa:bb:cc:dd:ee:ff',
    query_count: 90,
    active_bypass: null,
  },
];

export const localDns: LocalDnsRecord[] = [
  {
    id: 1,
    domain: 'nas.home.arpa',
    record_type: 'A',
    value: '192.168.1.10',
    ttl: 300,
    created_at: '2026-12-01T00:00:00Z',
  },
];

export const adminRoutes: Record<string, MockResponseInit> = {
  '/api/stats': { body: stats },
  '/api/queries': { body: queries },
  '/api/rules': { body: rules },
  '/api/lists': { body: lists },
  '/api/admin/bypass-requests': { body: bypassRequests },
  '/api/admin/bypasses': { body: activeBypasses },
  '/api/admin/clients': { body: knownClients },
  '/api/admin/upstreams': { body: { upstreams: stats.upstreams } },
  '/api/admin/local-dns': { body: localDns },
};

/** Records every WebSocket the app tries to open; tests trigger its events by hand. */
export class FakeWebSocket {
  static urls: string[] = [];
  static instances: FakeWebSocket[] = [];
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  constructor(url: string) {
    FakeWebSocket.urls.push(url);
    FakeWebSocket.instances.push(this);
  }
  close() {}
  /** Deliver a live query event. */
  emit(ev: QueryRecord) {
    this.onmessage?.({ data: JSON.stringify(ev) });
  }
}

export function installAdminMocks(overrides: Record<string, MockRoute> = {}) {
  FakeWebSocket.urls = [];
  FakeWebSocket.instances = [];
  vi.stubGlobal('WebSocket', FakeWebSocket);
  return installFetchRoutes({ ...adminRoutes, ...overrides });
}

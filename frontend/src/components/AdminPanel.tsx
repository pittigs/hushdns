import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Shield,
  ShieldAlert,
  ShieldCheck,
  Activity,
  ListFilter,
  Globe,
  Pause,
  Play,
  RefreshCw,
  Plus,
  Trash2,
  Search,
  Zap,
  Database as DbIcon,
  CheckCircle2,
  Ban,
  LogOut,
  Users,
  Clock,
  Check,
  X,
  UserCheck,
  Laptop,
  Settings,
} from 'lucide-react';
import {
  api,
  BlocklistRecord,
  BypassRequest,
  ClientBypass,
  CustomRule,
  DashboardStats,
  KnownClient,
  QueryRecord,
  UnauthorizedError,
} from '../api';
import { formatRemaining } from './UserPortal';
import QueryPieChart from './QueryPieChart';
import SettingsTab from './SettingsTab';

type AdminTab = 'dashboard' | 'bypasses' | 'logs' | 'rules' | 'lists' | 'settings';

interface AdminPanelProps {
  onOpenPortal: () => void;
  onUnauthorized: () => void;
}

export default function AdminPanel({ onOpenPortal, onUnauthorized }: AdminPanelProps) {
  const [tab, setTab] = useState<AdminTab>('dashboard');
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [queries, setQueries] = useState<QueryRecord[]>([]);
  const [rules, setRules] = useState<CustomRule[]>([]);
  const [lists, setLists] = useState<BlocklistRecord[]>([]);
  const [bypassRequests, setBypassRequests] = useState<BypassRequest[]>([]);
  const [activeBypasses, setActiveBypasses] = useState<ClientBypass[]>([]);
  const [knownClients, setKnownClients] = useState<KnownClient[]>([]);
  const [wsConnected, setWsConnected] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  // Query filters & rule/list forms
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [newRuleDomain, setNewRuleDomain] = useState('');
  const [newRuleType, setNewRuleType] = useState<'block' | 'allow'>('block');
  const [newListName, setNewListName] = useState('');
  const [newListUrl, setNewListUrl] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  // Admin direct bypass form
  const [bypassIp, setBypassIp] = useState('');
  const [bypassMac, setBypassMac] = useState('');
  const [bypassDevice, setBypassDevice] = useState('');
  const [bypassReason, setBypassReason] = useState('');
  const [bypassMode, setBypassMode] = useState<'preset' | 'custom' | 'permanent'>('preset');
  const [bypassDuration, setBypassDuration] = useState<number>(30);
  const [approveDurations, setApproveDurations] = useState<Record<number, number>>({});

  const [toast, setToast] = useState<{ text: string; isError?: boolean } | null>(null);
  const toastTimerRef = useRef<number | null>(null);

  const showToast = useCallback((text: string, isError = false) => {
    setToast({ text, isError });
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => setToast(null), 3500);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
    };
  }, []);

  const handleApiError = useCallback(
    (err: unknown) => {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
      }
    },
    [onUnauthorized]
  );

  const loadStats = useCallback(async () => {
    try {
      setStats(await api.getStats());
    } catch (e) {
      handleApiError(e);
    }
  }, [handleApiError]);

  const loadQueries = useCallback(async () => {
    try {
      setQueries(await api.getQueries(150, search, statusFilter));
    } catch (e) {
      handleApiError(e);
    }
  }, [search, statusFilter, handleApiError]);

  const loadRules = useCallback(async () => {
    try {
      setRules(await api.getRules());
    } catch (e) {
      handleApiError(e);
    }
  }, [handleApiError]);

  const loadLists = useCallback(async () => {
    try {
      setLists(await api.getLists());
    } catch (e) {
      handleApiError(e);
    }
  }, [handleApiError]);

  const loadBypassData = useCallback(async () => {
    try {
      const [reqs, active, clients] = await Promise.all([
        api.getBypassRequests(),
        api.getActiveBypasses(),
        api.getKnownClients(),
      ]);
      setBypassRequests(reqs);
      setActiveBypasses(active);
      setKnownClients(clients);
    } catch (e) {
      handleApiError(e);
    }
  }, [handleApiError]);

  useEffect(() => {
    loadStats();
    loadQueries();
    loadRules();
    loadLists();
    loadBypassData();
    const timer = setInterval(() => {
      loadStats();
      loadBypassData();
    }, 5000);
    const tick = setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      clearInterval(timer);
      clearInterval(tick);
    };
  }, [loadStats, loadQueries, loadRules, loadLists, loadBypassData]);

  useEffect(() => {
    loadQueries();
  }, [search, statusFilter, loadQueries]);

  // Live WebSocket stream for real-time query updates
  useEffect(() => {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/api/ws`;
    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let closedByCleanup = false;

    const connect = () => {
      ws = new WebSocket(wsUrl);
      ws.onopen = () => setWsConnected(true);
      ws.onclose = () => {
        setWsConnected(false);
        if (!closedByCleanup) {
          reconnectTimer = window.setTimeout(connect, 3000);
        }
      };
      ws.onmessage = (event) => {
        try {
          const ev: QueryRecord = JSON.parse(event.data);
          setQueries((prev) => [ev, ...prev].slice(0, 200));
          loadStats();
        } catch {
          // ignore
        }
      };
    };

    connect();
    return () => {
      closedByCleanup = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [loadStats]);

  const handleTogglePause = async () => {
    if (!stats) return;
    const next = !stats.blocking_paused;
    try {
      await api.setPause(next);
      await loadStats();
      showToast(next ? 'DNS-Blocking pausiert' : 'DNS-Blocking aktiviert');
    } catch (e) {
      handleApiError(e);
    }
  };

  const handleLogout = async () => {
    await api.logoutAdmin();
    onUnauthorized();
  };

  const handleQuickRule = async (domain: string, ruleType: 'block' | 'allow') => {
    try {
      await api.addRule(domain, ruleType);
      await Promise.all([loadRules(), loadStats()]);
      showToast(
        ruleType === 'block'
          ? `${domain} zur Blacklist hinzugefügt`
          : `${domain} zur Whitelist hinzugefügt`
      );
    } catch (e) {
      handleApiError(e);
    }
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newRuleDomain.trim()) return;
    try {
      await api.addRule(newRuleDomain.trim(), newRuleType);
      setNewRuleDomain('');
      await Promise.all([loadRules(), loadStats()]);
      showToast('Regel gespeichert');
    } catch (e) {
      handleApiError(e);
      showToast('Ungültige Domain', true);
    }
  };

  const handleDeleteRule = async (domain: string) => {
    try {
      await api.deleteRule(domain);
      await Promise.all([loadRules(), loadStats()]);
      showToast(`Regel für ${domain} entfernt`);
    } catch (e) {
      handleApiError(e);
    }
  };

  const handleAddList = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newListName.trim() || !newListUrl.trim()) return;
    try {
      await api.addList(newListName.trim(), newListUrl.trim());
      setNewListName('');
      setNewListUrl('');
      await Promise.all([loadLists(), loadStats()]);
      showToast('Blockliste hinzugefügt & geladen');
    } catch (e) {
      handleApiError(e);
      showToast('Blockliste konnte nicht hinzugefügt werden', true);
    }
  };

  const handleToggleList = async (id: number, enabled: boolean) => {
    try {
      await api.toggleList(id, enabled);
      await loadLists();
      showToast('Blockliste aktualisiert');
    } catch (e) {
      handleApiError(e);
    }
  };

  const handleDeleteList = async (id: number) => {
    try {
      await api.deleteList(id);
      await Promise.all([loadLists(), loadStats()]);
      showToast('Blockliste gelöscht');
    } catch (e) {
      handleApiError(e);
    }
  };

  const handleRefreshLists = async () => {
    setRefreshing(true);
    try {
      const res = await api.refreshLists();
      await Promise.all([loadLists(), loadStats()]);
      showToast(res.message);
    } catch (e) {
      handleApiError(e);
    } finally {
      setRefreshing(false);
    }
  };

  const handleApproveRequest = async (req: BypassRequest) => {
    const mins = approveDurations[req.id] ?? req.duration_minutes;
    try {
      await api.approveBypassRequest(req.id, { duration_minutes: mins });
      await Promise.all([loadBypassData(), loadStats()]);
      showToast(`Anfrage #${req.id} für ${mins} Min genehmigt`);
    } catch (e) {
      handleApiError(e);
    }
  };

  const handleRejectRequest = async (req: BypassRequest) => {
    try {
      await api.rejectBypassRequest(req.id);
      await Promise.all([loadBypassData(), loadStats()]);
      showToast(`Anfrage #${req.id} abgelehnt`);
    } catch (e) {
      handleApiError(e);
    }
  };

  const handleCreateDirectBypass = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!bypassIp.trim() && !bypassMac.trim()) {
      showToast('Bitte mindestens eine IP- oder MAC-Adresse angeben.', true);
      return;
    }
    try {
      await api.createAdminBypass({
        client_ip: bypassIp.trim() || undefined,
        client_mac: bypassMac.trim() || undefined,
        device_name: bypassDevice.trim() || undefined,
        reason: bypassReason.trim() || undefined,
        duration_minutes: bypassMode === 'permanent' ? null : bypassDuration,
      });
      setBypassIp('');
      setBypassMac('');
      setBypassDevice('');
      setBypassReason('');
      await Promise.all([loadBypassData(), loadStats()]);
      showToast('Client-Freigabe aktiviert');
    } catch (e) {
      handleApiError(e);
      showToast('Ungültige IP- oder MAC-Adresse', true);
    }
  };

  const handleRevokeBypass = async (id: number) => {
    try {
      await api.revokeBypass(id);
      await Promise.all([loadBypassData(), loadStats()]);
      showToast('Freigabe sofort widerrufen');
    } catch (e) {
      handleApiError(e);
    }
  };

  const pendingRequests = bypassRequests.filter((r) => r.status === 'pending');
  const decidedRequests = bypassRequests.filter((r) => r.status !== 'pending');
  const pendingCount = stats?.pending_requests_count ?? pendingRequests.length;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      {/* Top Navigation */}
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-semibold tracking-tight">DNS Blocker</h1>
                <span className="rounded-full bg-emerald-500/15 px-2 py-0.5 text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30">
                  Admin-Panel
                </span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <span
                  className={`inline-block h-2 w-2 rounded-full ${
                    wsConnected ? 'bg-emerald-400' : 'bg-amber-400'
                  }`}
                />
                <span>{wsConnected ? 'Live verbunden' : 'Verbinde…'}</span>
                {stats?.upstreams?.[0] && (
                  <>
                    <span>•</span>
                    <span className="font-mono text-slate-300">{stats.upstreams[0]}</span>
                  </>
                )}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              onClick={onOpenPortal}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 transition hover:bg-slate-800"
            >
              <Users className="h-3.5 w-3.5 text-sky-400" />
              Nutzer-Portal
            </button>

            <button
              onClick={handleTogglePause}
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-medium transition ${
                stats?.blocking_paused
                  ? 'bg-amber-500/20 text-amber-300 ring-1 ring-amber-500/40 hover:bg-amber-500/30'
                  : 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30 hover:bg-emerald-500/25'
              }`}
            >
              {stats?.blocking_paused ? (
                <>
                  <Play className="h-3.5 w-3.5" />
                  Blocking pausiert
                </>
              ) : (
                <>
                  <Pause className="h-3.5 w-3.5" />
                  Schutz aktiv
                </>
              )}
            </button>

            <button
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-400 transition hover:border-rose-500/40 hover:text-rose-300"
              title="Abmelden"
            >
              <LogOut className="h-3.5 w-3.5" />
              Abmelden
            </button>
          </div>
        </div>

        {/* Tabs */}
        <div className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 sm:px-6">
          {(
            [
              { id: 'dashboard', label: 'Dashboard', icon: Activity },
              { id: 'bypasses', label: 'Freigaben', icon: UserCheck, badge: pendingCount },
              { id: 'logs', label: 'Live Query-Log', icon: Search },
              { id: 'rules', label: 'Regeln', icon: ListFilter },
              { id: 'lists', label: 'Blocklisten', icon: Globe },
              { id: 'settings', label: 'Einstellungen', icon: Settings },
            ] as const
          ).map(({ id, label, icon: Icon, ...rest }) => {
            const badge = 'badge' in rest ? rest.badge : 0;
            return (
              <button
                key={id}
                onClick={() => setTab(id)}
                className={`flex shrink-0 items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition ${
                  tab === id
                    ? 'border-emerald-400 text-emerald-300'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="h-4 w-4" />
                {label}
                {badge > 0 && (
                  <span className="rounded-full bg-amber-500/20 px-2 py-0.5 text-[11px] font-semibold text-amber-300 ring-1 ring-amber-500/40">
                    {badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </header>

      {/* Main Content */}
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {tab === 'dashboard' && stats && (
          <div className="space-y-6">
            {/* KPI Cards */}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <KpiCard
                title="DNS-Anfragen gesamt"
                value={stats.total_queries.toLocaleString('de-DE')}
                sub={`${stats.blocked_rules_count.toLocaleString('de-DE')} geblockte Domains geladen`}
                icon={<Activity className="h-5 w-5 text-sky-400" />}
              />
              <KpiCard
                title="Blockiert"
                value={`${stats.blocked_queries.toLocaleString('de-DE')} (${stats.block_rate.toFixed(1)}%)`}
                sub={
                  stats.bypassed_queries > 0
                    ? `${stats.bypassed_queries.toLocaleString('de-DE')} via Client-Freigabe durchgelassen`
                    : 'Werbung & Tracker gestoppt'
                }
                icon={<ShieldAlert className="h-5 w-5 text-rose-400" />}
              />
              <KpiCard
                title="Cache-Hits"
                value={stats.cached_queries.toLocaleString('de-DE')}
                sub={`${stats.cache_entries.toLocaleString('de-DE')} aktuell im RAM-Cache`}
                icon={<DbIcon className="h-5 w-5 text-emerald-400" />}
              />
              <KpiCard
                title="Ø Antwortzeit"
                value={`${stats.avg_latency_ms.toFixed(2)} ms`}
                sub={`${stats.active_bypasses_count} aktive Client-Freigabe(n)`}
                icon={<Zap className="h-5 w-5 text-amber-400" />}
              />
            </div>

            {/* 24h Activity Bar Chart & Query Distribution Donut Chart */}
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 lg:col-span-8">
                <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
                    Aktivität (Letzte 24 Stunden, UTC)
                  </h2>
                  <div className="flex items-center gap-4 text-xs text-slate-400">
                    <span className="flex items-center gap-1.5">
                      <span className="h-2.5 w-2.5 rounded-sm bg-sky-500/80" /> Erlaubt
                    </span>
                    <span className="flex items-center gap-1.5">
                      <span className="h-2.5 w-2.5 rounded-sm bg-rose-500/90" /> Blockiert
                    </span>
                  </div>
                </div>
                {(() => {
                  const maxVal = Math.max(...stats.timeline.map((b) => b.total), 1);
                  return (
                    <div className="relative">
                      {/* Subtle Y-axis gridlines */}
                      <div className="pointer-events-none absolute inset-x-0 top-0 bottom-6 flex flex-col justify-between">
                        {[maxVal, Math.round(maxVal / 2), 0].map((tick, idx) => (
                          <div
                            key={idx}
                            className="flex items-center gap-2 border-b border-dashed border-slate-800/80 pb-0.5 text-[10px] text-slate-500"
                          >
                            <span className="w-7 text-right font-mono">{tick}</span>
                          </div>
                        ))}
                      </div>

                      <div className="ml-9 flex h-44 items-end gap-1.5 pt-2">
                        {stats.timeline.map((bucket, idx) => {
                          const totalH =
                            bucket.total > 0 ? Math.max((bucket.total / maxVal) * 100, 6) : 2;
                          const blockedPct =
                            bucket.total > 0 ? (bucket.blocked / bucket.total) * 100 : 0;
                          const label = bucket.hour.slice(11, 16);
                          const showTick = idx % 3 === 0 || idx === stats.timeline.length - 1;
                          return (
                            <div
                              key={bucket.hour}
                              className="group flex flex-1 flex-col items-center gap-1.5"
                              title={`${bucket.hour}: ${bucket.total} gesamt, ${bucket.blocked} blockiert`}
                            >
                              <div className="flex h-36 w-full items-end justify-center">
                                <div
                                  className={`flex w-full max-w-[24px] flex-col justify-end overflow-hidden rounded-t transition-all ${
                                    bucket.total > 0 ? 'bg-sky-500/80' : 'bg-slate-800/60'
                                  }`}
                                  style={{ height: `${totalH}%` }}
                                >
                                  {bucket.blocked > 0 && (
                                    <div
                                      className="w-full bg-rose-500/90"
                                      style={{ height: `${blockedPct}%` }}
                                    />
                                  )}
                                </div>
                              </div>
                              <span className="h-4 text-[10px] font-mono text-slate-500">
                                {showTick ? label : ''}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  );
                })()}
              </section>

              <QueryPieChart stats={stats} className="lg:col-span-4" />
            </div>

            {/* Top Lists (3 columns from md breakpoint) */}
            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <TopListCard
                title="Top Blockierte Domains"
                items={stats.top_blocked.map((d) => ({ label: d.domain, count: d.count }))}
                accent="text-rose-400"
              />
              <TopListCard
                title="Top Erlaubte Domains"
                items={stats.top_allowed.map((d) => ({ label: d.domain, count: d.count }))}
                accent="text-emerald-400"
              />
              <TopListCard
                title="Top Clients"
                items={stats.top_clients.map((c) => ({ label: c.client_ip, count: c.count }))}
                accent="text-sky-400"
              />
            </div>

            {/* Active Upstreams Info */}
            <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
              <h2 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">
                Aktive Upstream-DNS-Server (Prioritätsreihenfolge)
              </h2>
              <div className="flex flex-wrap gap-2">
                {stats.upstreams.map((u, idx) => (
                  <span
                    key={u}
                    className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 font-mono text-xs text-slate-200"
                  >
                    <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
                    <span className="text-slate-400">#{idx + 1}</span> {u}
                  </span>
                ))}
              </div>
            </section>
          </div>
        )}

        {tab === 'bypasses' && (
          <div className="space-y-6">
            {/* Pending User Requests */}
            <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
              <div className="mb-4 flex items-center justify-between">
                <div>
                  <h2 className="text-base font-semibold text-slate-100">
                    Offene Nutzer-Anfragen
                  </h2>
                  <p className="text-xs text-slate-400">
                    Nutzer können im Portal eine zeitlich begrenzte Ausnahme für IP + MAC anfragen.
                  </p>
                </div>
                {pendingRequests.length > 0 && (
                  <span className="rounded-full bg-amber-500/15 px-3 py-1 text-xs font-medium text-amber-300 ring-1 ring-amber-500/30">
                    {pendingRequests.length} offen
                  </span>
                )}
              </div>

              {pendingRequests.length === 0 ? (
                <p className="py-4 text-sm text-slate-500">
                  Aktuell liegen keine offenen Ausnahme-Anfragen vor.
                </p>
              ) : (
                <div className="divide-y divide-slate-800/80">
                  {pendingRequests.map((req) => {
                    const chosenDuration = approveDurations[req.id] ?? req.duration_minutes;
                    return (
                      <div
                        key={req.id}
                        className="flex flex-wrap items-center justify-between gap-4 py-3.5"
                      >
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-sm font-semibold text-slate-100">
                              {req.client_ip}
                            </span>
                            {req.client_mac && (
                              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-xs text-emerald-300">
                                {req.client_mac}
                              </span>
                            )}
                            {req.device_name && (
                              <span className="rounded bg-sky-500/15 px-2 py-0.5 text-xs text-sky-300">
                                {req.device_name}
                              </span>
                            )}
                          </div>
                          <p className="text-xs text-slate-400">
                            Grund: <span className="text-slate-200">{req.reason || '—'}</span> •
                            Gewünscht: {req.duration_minutes} Min •{' '}
                            {new Date(req.created_at).toLocaleString('de-DE')}
                          </p>
                        </div>

                        <div className="flex flex-wrap items-center gap-2">
                          <div className="flex items-center gap-1.5">
                            <input
                              type="number"
                              min={1}
                              max={10080}
                              value={chosenDuration}
                              onChange={(e) =>
                                setApproveDurations((prev) => ({
                                  ...prev,
                                  [req.id]: Number(e.target.value),
                                }))
                              }
                              className="w-20 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                            />
                            <span className="text-xs text-slate-400">Min</span>
                          </div>
                          <button
                            onClick={() => handleApproveRequest(req)}
                            className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                          >
                            <Check className="h-3.5 w-3.5" /> Genehmigen
                          </button>
                          <button
                            onClick={() => handleRejectRequest(req)}
                            className="inline-flex items-center gap-1 rounded-lg bg-rose-500/15 px-3 py-1.5 text-xs font-medium text-rose-300 ring-1 ring-rose-500/30 hover:bg-rose-500/25"
                          >
                            <X className="h-3.5 w-3.5" /> Ablehnen
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* Admin Direct Bypass Form + LAN Client Quick-Fill */}
            <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
              <h2 className="text-base font-semibold text-slate-100">
                Client direkt freischalten (Admin)
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Füge jederzeit ein Gerät per IP- und/oder MAC-Adresse für X Minuten oder unbefristet
                zur Ausnahme hinzu.
              </p>

              {knownClients.length > 0 && (
                <div className="mt-4">
                  <div className="mb-2 text-xs font-medium uppercase tracking-wider text-slate-400">
                    Erkannte Netzwerkgeräte (Klick zum Ausfüllen)
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {knownClients.slice(0, 12).map((c) => (
                      <button
                        key={c.client_ip}
                        type="button"
                        onClick={() => {
                          setBypassIp(c.client_ip);
                          setBypassMac(c.client_mac ?? '');
                        }}
                        className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 transition hover:border-emerald-500/50 hover:bg-slate-800"
                      >
                        <Laptop className="h-3.5 w-3.5 text-sky-400" />
                        <span className="font-mono">{c.client_ip}</span>
                        {c.client_mac && (
                          <span className="font-mono text-emerald-300">({c.client_mac})</span>
                        )}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              <form onSubmit={handleCreateDirectBypass} className="mt-4 space-y-4">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <input
                    type="text"
                    value={bypassIp}
                    onChange={(e) => setBypassIp(e.target.value)}
                    placeholder="IP-Adresse (z. B. 192.168.1.42)"
                    className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                  />
                  <input
                    type="text"
                    value={bypassMac}
                    onChange={(e) => setBypassMac(e.target.value)}
                    placeholder="MAC-Adresse (aa:bb:cc:dd:ee:ff)"
                    className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                  />
                  <input
                    type="text"
                    value={bypassDevice}
                    onChange={(e) => setBypassDevice(e.target.value)}
                    placeholder="Gerätename (optional)"
                    className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                  />
                  <input
                    type="text"
                    value={bypassReason}
                    onChange={(e) => setBypassReason(e.target.value)}
                    placeholder="Grund (optional)"
                    className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex flex-wrap items-center gap-2">
                    {[5, 15, 30, 60].map((m) => (
                      <button
                        key={m}
                        type="button"
                        onClick={() => {
                          setBypassMode('preset');
                          setBypassDuration(m);
                        }}
                        className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                          bypassMode !== 'permanent' && bypassDuration === m
                            ? 'bg-emerald-500 text-slate-950'
                            : 'border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
                        }`}
                      >
                        {m} Min
                      </button>
                    ))}
                    <div className="flex items-center gap-1.5">
                      <input
                        type="number"
                        min={1}
                        max={525600}
                        value={bypassDuration}
                        onChange={(e) => {
                          setBypassMode('custom');
                          setBypassDuration(Number(e.target.value));
                        }}
                        className="w-20 rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
                      />
                      <span className="text-xs text-slate-400">Min</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setBypassMode('permanent')}
                      className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                        bypassMode === 'permanent'
                          ? 'bg-sky-500 text-slate-950'
                          : 'border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
                      }`}
                    >
                      Unbefristet
                    </button>
                  </div>

                  <button
                    type="submit"
                    className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
                  >
                    <Plus className="h-4 w-4" /> Client freischalten
                  </button>
                </div>
              </form>
            </section>

            {/* Active Bypasses Table */}
            <section className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/60">
              <div className="border-b border-slate-800 px-5 py-3.5">
                <h2 className="text-base font-semibold text-slate-100">
                  Aktive Client-Freigaben ({activeBypasses.length})
                </h2>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
                    <tr>
                      <th className="px-4 py-3">IP-Adresse</th>
                      <th className="px-4 py-3">MAC-Adresse</th>
                      <th className="px-4 py-3">Gerät / Grund</th>
                      <th className="px-4 py-3">Quelle</th>
                      <th className="px-4 py-3">Restzeit</th>
                      <th className="px-4 py-3 text-right">Widerrufen</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {activeBypasses.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                          Keine aktiven Client-Freigaben.
                        </td>
                      </tr>
                    ) : (
                      activeBypasses.map((b) => (
                        <tr key={b.id} className="hover:bg-slate-800/30">
                          <td className="px-4 py-3 font-mono text-xs text-slate-100">
                            {b.client_ip || '—'}
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-emerald-300">
                            {b.client_mac || '—'}
                          </td>
                          <td className="px-4 py-3 text-xs text-slate-300">
                            {[b.device_name, b.reason].filter(Boolean).join(' — ') || '—'}
                          </td>
                          <td className="px-4 py-3">
                            <span
                              className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                                b.created_by === 'admin'
                                  ? 'bg-sky-500/15 text-sky-300'
                                  : 'bg-amber-500/15 text-amber-300'
                              }`}
                            >
                              {b.created_by === 'admin' ? 'Admin' : 'Anfrage'}
                            </span>
                          </td>
                          <td className="px-4 py-3 font-mono text-xs text-amber-300">
                            <span className="inline-flex items-center gap-1">
                              <Clock className="h-3.5 w-3.5" />
                              {formatRemaining(b.expires_at, nowMs)}
                            </span>
                          </td>
                          <td className="px-4 py-3 text-right">
                            <button
                              onClick={() => handleRevokeBypass(b.id)}
                              className="inline-flex items-center gap-1 rounded-md bg-rose-500/15 px-2.5 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/25"
                            >
                              <Trash2 className="h-3.5 w-3.5" /> Sofort widerrufen
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            {/* Recent Decided Requests */}
            {decidedRequests.length > 0 && (
              <section className="rounded-2xl border border-slate-800 bg-slate-900/40 p-5">
                <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">
                  Verlauf entschiedener Anfragen
                </h3>
                <div className="space-y-2 text-xs text-slate-400">
                  {decidedRequests.slice(0, 10).map((r) => (
                    <div key={r.id} className="flex flex-wrap items-center justify-between gap-2">
                      <span>
                        <span className="font-mono text-slate-200">{r.client_ip}</span>
                        {r.client_mac ? ` (${r.client_mac})` : ''} • {r.duration_minutes} Min •{' '}
                        {r.reason || 'ohne Grund'}
                      </span>
                      <span
                        className={
                          r.status === 'approved' ? 'text-emerald-400' : 'text-rose-400'
                        }
                      >
                        {r.status === 'approved' ? 'Genehmigt' : 'Abgelehnt'}
                      </span>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </div>
        )}

        {tab === 'logs' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-3">
              <div className="relative min-w-[240px] flex-1">
                <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
                <input
                  type="text"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Domain, IP oder MAC suchen…"
                  className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-sm text-slate-200 focus:border-emerald-500 focus:outline-none"
              >
                <option value="all">Alle Status</option>
                <option value="blocked">Blockiert</option>
                <option value="bypassed">Bypass</option>
                <option value="cached">Cache-Hit</option>
                <option value="forwarded">Upstream</option>
                <option value="local">Lokal-DNS</option>
                <option value="error">Fehler</option>
              </select>
            </div>

            <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-slate-900/60">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Zeit</th>
                    <th className="px-4 py-3">Domain</th>
                    <th className="px-4 py-3">Typ</th>
                    <th className="px-4 py-3">Client (IP / MAC)</th>
                    <th className="px-4 py-3">Status</th>
                    <th className="px-4 py-3 text-right">Latenz</th>
                    <th className="px-4 py-3 text-right">Aktion</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {queries.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                        Keine Einträge gefunden.
                      </td>
                    </tr>
                  ) : (
                    queries.map((q, idx) => (
                      <tr
                        key={`${q.timestamp}-${q.domain}-${idx}`}
                        className="hover:bg-slate-800/40"
                      >
                        <td className="whitespace-nowrap px-4 py-2.5 font-mono text-xs text-slate-400">
                          {new Date(q.timestamp).toLocaleTimeString('de-DE')}
                        </td>
                        <td className="max-w-xs truncate px-4 py-2.5 font-mono text-xs text-slate-100">
                          {q.domain}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-slate-400">
                          {q.query_type}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-xs text-slate-300">
                          <div>{q.client_ip}</div>
                          {q.client_mac && (
                            <div className="text-[11px] text-slate-500">{q.client_mac}</div>
                          )}
                        </td>
                        <td className="px-4 py-2.5">
                          <StatusBadge status={q.status} />
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono text-xs text-slate-300">
                          {q.latency_ms.toFixed(2)} ms
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 text-right">
                          {q.status === 'blocked' ? (
                            <button
                              onClick={() => handleQuickRule(q.domain, 'allow')}
                              className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2 py-1 text-xs font-medium text-emerald-300 hover:bg-emerald-500/25"
                            >
                              <CheckCircle2 className="h-3.5 w-3.5" /> Erlauben
                            </button>
                          ) : (
                            <button
                              onClick={() => handleQuickRule(q.domain, 'block')}
                              className="inline-flex items-center gap-1 rounded-md bg-rose-500/15 px-2 py-1 text-xs font-medium text-rose-300 hover:bg-rose-500/25"
                            >
                              <Ban className="h-3.5 w-3.5" /> Blockieren
                            </button>
                          )}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'rules' && (
          <div className="space-y-6">
            <form
              onSubmit={handleAddRule}
              className="space-y-2 rounded-2xl border border-slate-800 bg-slate-900/60 p-4"
            >
              <div className="flex flex-wrap items-center gap-3">
                <input
                  type="text"
                  value={newRuleDomain}
                  onChange={(e) => setNewRuleDomain(e.target.value)}
                  placeholder="z. B. ads.example.com"
                  className="min-w-[220px] flex-1 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
                <select
                  value={newRuleType}
                  onChange={(e) => setNewRuleType(e.target.value as 'block' | 'allow')}
                  className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-200"
                >
                  <option value="block">Blacklist (Blockieren)</option>
                  <option value="allow">Whitelist (Immer erlauben)</option>
                </select>
                <button
                  type="submit"
                  className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-medium text-slate-950 hover:bg-emerald-400"
                >
                  <Plus className="h-4 w-4" /> Hinzufügen
                </button>
              </div>
              <p className="text-xs text-slate-400">
                Hinweis: Die Eingabe von <code className="text-slate-200">example.com</code>{' '}
                blockiert automatisch auch alle Subdomains wie{' '}
                <code className="text-slate-200">*.example.com</code>. Whitelist-Regeln haben
                immer Vorrang.
              </p>
            </form>

            <div className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/60">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Domain</th>
                    <th className="px-4 py-3">Typ</th>
                    <th className="px-4 py-3 text-right">Entfernen</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {rules.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="px-4 py-8 text-center text-slate-500">
                        Noch keine eigenen Regeln angelegt.
                      </td>
                    </tr>
                  ) : (
                    rules.map((r) => (
                      <tr key={r.id}>
                        <td className="px-4 py-3 font-mono text-xs text-slate-100">{r.domain}</td>
                        <td className="px-4 py-3">
                          <span
                            className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${
                              r.rule_type === 'allow'
                                ? 'bg-emerald-500/15 text-emerald-300'
                                : 'bg-rose-500/15 text-rose-300'
                            }`}
                          >
                            {r.rule_type === 'allow' ? 'Whitelist' : 'Blacklist'}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-right">
                          <button
                            onClick={() => handleDeleteRule(r.domain)}
                            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                            title="Entfernen"
                          >
                            <Trash2 className="h-4 w-4" />
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'lists' && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-base font-semibold">Remote-Blocklisten (Hosts / Adblock)</h2>
              <button
                onClick={handleRefreshLists}
                disabled={refreshing}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
              >
                <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
                {refreshing ? 'Aktualisiere…' : 'Alle Listen jetzt aktualisieren'}
              </button>
            </div>

            <form
              onSubmit={handleAddList}
              className="grid grid-cols-1 gap-3 rounded-2xl border border-slate-800 bg-slate-900/60 p-4 sm:grid-cols-12"
            >
              <input
                type="text"
                value={newListName}
                onChange={(e) => setNewListName(e.target.value)}
                placeholder="Name (z. B. HaGeZi Threat Intelligence)"
                className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none sm:col-span-4"
              />
              <input
                type="url"
                value={newListUrl}
                onChange={(e) => setNewListUrl(e.target.value)}
                placeholder="https://…/pro.plus.txt"
                className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none sm:col-span-6"
              />
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-medium text-slate-950 hover:bg-emerald-400 sm:col-span-2"
              >
                <Plus className="h-4 w-4" /> Hinzufügen
              </button>
            </form>

            <div className="space-y-3">
              {lists.map((list) => (
                <div
                  key={list.id}
                  className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-slate-900/60 p-4"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-slate-100">{list.name}</span>
                      <span className="rounded-full bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                        {list.rule_count.toLocaleString('de-DE')} Einträge
                      </span>
                      {list.last_updated && (
                        <span className="text-xs text-slate-400">
                          • Aktualisiert: {new Date(list.last_updated).toLocaleString('de-DE')}
                        </span>
                      )}
                    </div>
                    <p className="truncate font-mono text-xs text-slate-400">{list.url}</p>
                  </div>

                  <div className="flex items-center gap-3">
                    <button
                      type="button"
                      role="switch"
                      aria-checked={list.enabled}
                      onClick={() => handleToggleList(list.id, !list.enabled)}
                      className="inline-flex items-center gap-2 text-xs font-medium text-slate-300"
                    >
                      <span
                        className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors ${
                          list.enabled ? 'bg-emerald-500' : 'bg-slate-700'
                        }`}
                      >
                        <span
                          className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                            list.enabled ? 'translate-x-6' : 'translate-x-1'
                          }`}
                        />
                      </span>
                      <span>{list.enabled ? 'Aktiv' : 'Aus'}</span>
                    </button>

                    <button
                      onClick={() => handleDeleteList(list.id)}
                      className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-rose-400"
                      title="Löschen"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {tab === 'settings' && (
          <SettingsTab
            onSaved={loadStats}
            onUnauthorized={onUnauthorized}
            showToast={showToast}
          />
        )}
      </main>

      {toast && (
        <div
          className={`fixed bottom-5 right-5 z-50 rounded-xl border bg-slate-900 px-4 py-2.5 text-sm font-medium shadow-xl ${
            toast.isError
              ? 'border-rose-500/40 text-rose-300'
              : 'border-emerald-500/30 text-emerald-300'
          }`}
        >
          {toast.text}
        </div>
      )}
    </div>
  );
}

function KpiCard({
  title,
  value,
  sub,
  icon,
}: {
  title: string;
  value: string;
  sub: string;
  icon: React.ReactNode;
}) {
  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium uppercase tracking-wider text-slate-400">{title}</span>
        {icon}
      </div>
      <div className="mt-2 text-2xl font-semibold tracking-tight text-slate-50">{value}</div>
      <div className="mt-1 text-xs text-slate-400">{sub}</div>
    </div>
  );
}

function TopListCard({
  title,
  items,
  accent,
}: {
  title: string;
  items: { label: string; count: number }[];
  accent: string;
}) {
  return (
    <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
      <h3 className="mb-3 text-sm font-semibold uppercase tracking-wider text-slate-400">
        {title}
      </h3>
      {items.length === 0 ? (
        <p className="py-4 text-xs text-slate-500">Noch keine Daten</p>
      ) : (
        <ul className="space-y-2">
          {items.map((item) => (
            <li key={item.label} className="flex items-center justify-between gap-2 text-xs">
              <span className="truncate font-mono text-slate-200">{item.label}</span>
              <span className={`font-semibold ${accent}`}>
                {item.count.toLocaleString('de-DE')}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function StatusBadge({ status }: { status: QueryRecord['status'] }) {
  const styles: Record<QueryRecord['status'], string> = {
    blocked: 'bg-rose-500/15 text-rose-300 ring-rose-500/30',
    bypassed: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
    cached: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
    forwarded: 'bg-sky-500/15 text-sky-300 ring-sky-500/30',
    local: 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/30',
    error: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
  };
  const labels: Record<QueryRecord['status'], string> = {
    blocked: 'Blockiert',
    bypassed: 'Bypass',
    cached: 'Cache-Hit',
    forwarded: 'Upstream',
    local: 'Lokal-DNS',
    error: 'Fehler',
  };
  return (
    <span
      className={`inline-flex rounded-full px-2 py-0.5 text-xs font-medium ring-1 ${styles[status]}`}
    >
      {labels[status]}
    </span>
  );
}

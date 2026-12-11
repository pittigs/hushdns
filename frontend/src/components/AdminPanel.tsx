import React, { useCallback, useEffect, useState } from 'react';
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
import { describeApiError } from '../errors';
import SettingsTab from './SettingsTab';
import AdminHeader, { ADMIN_TABPANEL_ID, AdminTab } from './admin/AdminHeader';
import BypassesTab from './admin/BypassesTab';
import DashboardTab from './admin/DashboardTab';
import ListsTab from './admin/ListsTab';
import { TabState } from './admin/LoadState';
import QueryLogTab from './admin/QueryLogTab';
import RulesTab from './admin/RulesTab';
import Toast from './admin/Toast';
import { useLiveQueries } from './admin/useLiveQueries';
import { useToast } from './admin/useToast';

interface AdminPanelProps {
  onOpenPortal: () => void;
  onUnauthorized: () => void;
}

type DataKey = 'stats' | 'queries' | 'rules' | 'lists' | 'bypasses';

export default function AdminPanel({ onOpenPortal, onUnauthorized }: AdminPanelProps) {
  const [tab, setTab] = useState<AdminTab>('dashboard');
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [queries, setQueries] = useState<QueryRecord[]>([]);
  const [rules, setRules] = useState<CustomRule[]>([]);
  const [lists, setLists] = useState<BlocklistRecord[]>([]);
  const [bypassRequests, setBypassRequests] = useState<BypassRequest[]>([]);
  const [activeBypasses, setActiveBypasses] = useState<ClientBypass[]>([]);
  const [knownClients, setKnownClients] = useState<KnownClient[]>([]);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const [loaded, setLoaded] = useState<Partial<Record<DataKey, boolean>>>({});
  const [loadErrors, setLoadErrors] = useState<Partial<Record<DataKey, string>>>({});
  const { toast, showToast } = useToast();

  const reportError = useCallback(
    (err: unknown, fallback: string) => {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      showToast(describeApiError(err, fallback), true);
    },
    [onUnauthorized, showToast]
  );

  /** Run a loader and record its loaded/error state for the tab UI. */
  const track = useCallback(
    async (key: DataKey, fallback: string, load: () => Promise<void>) => {
      try {
        await load();
        setLoaded((prev) => (prev[key] ? prev : { ...prev, [key]: true }));
        setLoadErrors((prev) => {
          if (!(key in prev)) return prev;
          const next = { ...prev };
          delete next[key];
          return next;
        });
      } catch (e) {
        if (e instanceof UnauthorizedError) {
          onUnauthorized();
          return;
        }
        const message = describeApiError(e, fallback);
        setLoadErrors((prev) => (prev[key] === message ? prev : { ...prev, [key]: message }));
      }
    },
    [onUnauthorized]
  );

  const loadStats = useCallback(
    () =>
      track('stats', 'Statistiken konnten nicht geladen werden.', async () => {
        setStats(await api.getStats());
      }),
    [track]
  );

  const loadQueries = useCallback(
    () =>
      track('queries', 'Query-Log konnte nicht geladen werden.', async () => {
        setQueries(await api.getQueries(150, search, statusFilter));
      }),
    [track, search, statusFilter]
  );

  const loadRules = useCallback(
    () =>
      track('rules', 'Regeln konnten nicht geladen werden.', async () => {
        setRules(await api.getRules());
      }),
    [track]
  );

  const loadLists = useCallback(
    () =>
      track('lists', 'Blocklisten konnten nicht geladen werden.', async () => {
        setLists(await api.getLists());
      }),
    [track]
  );

  const loadBypassData = useCallback(
    () =>
      track('bypasses', 'Freigaben konnten nicht geladen werden.', async () => {
        const [reqs, active, clients] = await Promise.all([
          api.getBypassRequests(),
          api.getActiveBypasses(),
          api.getKnownClients(),
        ]);
        setBypassRequests(reqs);
        setActiveBypasses(active);
        setKnownClients(clients);
      }),
    [track]
  );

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
    return () => clearInterval(timer);
  }, [loadStats, loadQueries, loadRules, loadLists, loadBypassData]);

  useEffect(() => {
    loadQueries();
  }, [search, statusFilter, loadQueries]);

  const handleLiveQuery = useCallback(
    (ev: QueryRecord) => {
      setQueries((prev) => [ev, ...prev].slice(0, 200));
      loadStats();
    },
    [loadStats]
  );
  const wsConnected = useLiveQueries(handleLiveQuery);

  const handleTogglePause = async () => {
    if (!stats) return;
    const next = !stats.blocking_paused;
    try {
      await api.setPause(next);
      await loadStats();
      showToast(next ? 'DNS-Blocking pausiert' : 'DNS-Blocking aktiviert');
    } catch (e) {
      reportError(e, 'Blocking-Status konnte nicht geändert werden.');
    }
  };

  const handleLogout = async () => {
    try {
      await api.logoutAdmin();
      onUnauthorized();
    } catch (e) {
      reportError(e, 'Abmelden fehlgeschlagen.');
    }
  };

  const reloadRulesAndStats = useCallback(
    () => Promise.all([loadRules(), loadStats()]),
    [loadRules, loadStats]
  );
  const reloadBypassesAndStats = useCallback(
    () => Promise.all([loadBypassData(), loadStats()]),
    [loadBypassData, loadStats]
  );

  const pendingCount =
    stats?.pending_requests_count ?? bypassRequests.filter((r) => r.status === 'pending').length;
  const ctx = { showToast, reportError };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <AdminHeader
        tab={tab}
        onTabChange={setTab}
        stats={stats}
        wsConnected={wsConnected}
        pendingCount={pendingCount}
        onOpenPortal={onOpenPortal}
        onTogglePause={handleTogglePause}
        onLogout={handleLogout}
      />

      {/* Main Content */}
      <main
        id={ADMIN_TABPANEL_ID}
        role="tabpanel"
        aria-labelledby={`admin-tab-${tab}`}
        tabIndex={-1}
        className="mx-auto max-w-7xl px-4 py-6 focus:outline-none sm:px-6"
      >
        {tab === 'dashboard' && (
          <TabState
            loaded={Boolean(loaded.stats && stats)}
            error={loadErrors.stats}
            loadingLabel="Lade Dashboard…"
            onRetry={loadStats}
          >
            {stats && <DashboardTab stats={stats} />}
          </TabState>
        )}

        {tab === 'bypasses' && (
          <TabState
            loaded={Boolean(loaded.bypasses)}
            error={loadErrors.bypasses}
            loadingLabel="Lade Freigaben…"
            onRetry={loadBypassData}
          >
            <BypassesTab
              bypassRequests={bypassRequests}
              activeBypasses={activeBypasses}
              knownClients={knownClients}
              onChanged={reloadBypassesAndStats}
              {...ctx}
            />
          </TabState>
        )}

        {tab === 'logs' && (
          <TabState
            loaded={Boolean(loaded.queries)}
            error={loadErrors.queries}
            loadingLabel="Lade Query-Log…"
            onRetry={loadQueries}
          >
            <QueryLogTab
              queries={queries}
              search={search}
              onSearchChange={setSearch}
              statusFilter={statusFilter}
              onStatusFilterChange={setStatusFilter}
              onRulesChanged={reloadRulesAndStats}
              {...ctx}
            />
          </TabState>
        )}

        {tab === 'rules' && (
          <TabState
            loaded={Boolean(loaded.rules)}
            error={loadErrors.rules}
            loadingLabel="Lade Regeln…"
            onRetry={loadRules}
          >
            <RulesTab rules={rules} onChanged={reloadRulesAndStats} {...ctx} />
          </TabState>
        )}

        {tab === 'lists' && (
          <TabState
            loaded={Boolean(loaded.lists)}
            error={loadErrors.lists}
            loadingLabel="Lade Blocklisten…"
            onRetry={loadLists}
          >
            <ListsTab lists={lists} reloadLists={loadLists} reloadStats={loadStats} {...ctx} />
          </TabState>
        )}

        {tab === 'settings' && (
          <SettingsTab onSaved={loadStats} onUnauthorized={onUnauthorized} showToast={showToast} />
        )}
      </main>

      <Toast toast={toast} />
    </div>
  );
}

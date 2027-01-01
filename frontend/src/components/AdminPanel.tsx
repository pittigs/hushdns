import React, { useCallback, useEffect, useRef, useState } from 'react';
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
import SettingsTab, { EMPTY_UPSTREAM_DRAFT, UpstreamDraft } from './SettingsTab';
import AdminHeader, { ADMIN_TABPANEL_ID, AdminTab } from './admin/AdminHeader';
import BypassesTab from './admin/BypassesTab';
import DashboardTab from './admin/DashboardTab';
import ListsTab from './admin/ListsTab';
import { TabState } from './admin/LoadState';
import QueryLogTab from './admin/QueryLogTab';
import RulesTab from './admin/RulesTab';
import Toast from './admin/Toast';
import { useBusyKeys } from './admin/useBusyKeys';
import { useDataLoader } from './admin/useDataLoader';
import { useLiveQueries } from './admin/useLiveQueries';
import { useQueryLog } from './admin/useQueryLog';
import { useToast } from './admin/useToast';

interface AdminPanelProps {
  onOpenPortal: () => void;
  onUnauthorized: () => void;
}

const LIVE_STATS_INTERVAL_MS = 2000;

export default function AdminPanel({ onOpenPortal, onUnauthorized }: AdminPanelProps) {
  const [tab, setTab] = useState<AdminTab>('dashboard');
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [rules, setRules] = useState<CustomRule[]>([]);
  const [lists, setLists] = useState<BlocklistRecord[]>([]);
  const [bypassRequests, setBypassRequests] = useState<BypassRequest[]>([]);
  const [activeBypasses, setActiveBypasses] = useState<ClientBypass[]>([]);
  const [knownClients, setKnownClients] = useState<KnownClient[]>([]);
  // Lives here because the settings tab unmounts when another tab is opened.
  const [upstreamDraft, setUpstreamDraft] = useState<UpstreamDraft>(EMPTY_UPSTREAM_DRAFT);
  const { loaded, loadErrors, load, discardPending } = useDataLoader(onUnauthorized);
  const { run } = useBusyKeys();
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

  const loadStats = useCallback(
    () =>
      load({
        key: 'stats',
        fallback: 'Statistiken konnten nicht geladen werden.',
        fetch: api.getStats,
        apply: setStats,
      }),
    [load]
  );

  const loadRules = useCallback(
    () =>
      load({
        key: 'rules',
        fallback: 'Regeln konnten nicht geladen werden.',
        fetch: api.getRules,
        apply: setRules,
      }),
    [load]
  );

  const loadLists = useCallback(
    () =>
      load({
        key: 'lists',
        fallback: 'Blocklisten konnten nicht geladen werden.',
        fetch: api.getLists,
        apply: setLists,
      }),
    [load]
  );

  const loadBypassData = useCallback(
    () =>
      load({
        key: 'bypasses',
        fallback: 'Freigaben konnten nicht geladen werden.',
        fetch: () =>
          Promise.all([api.getBypassRequests(), api.getActiveBypasses(), api.getKnownClients()]),
        apply: ([reqs, active, clients]) => {
          setBypassRequests(reqs);
          setActiveBypasses(active);
          setKnownClients(clients);
        },
      }),
    [load]
  );

  useEffect(() => {
    loadStats();
    loadRules();
    loadLists();
    loadBypassData();
    const timer = setInterval(() => {
      loadStats();
      loadBypassData();
    }, 5000);
    return () => clearInterval(timer);
  }, [loadStats, loadRules, loadLists, loadBypassData]);

  const queryLog = useQueryLog(load);
  const { addLive, reload: loadQueries } = queryLog;

  // Live events refresh the stats at most once per LIVE_STATS_INTERVAL_MS.
  const liveStatsTimer = useRef<number | null>(null);
  useEffect(
    () => () => {
      if (liveStatsTimer.current !== null) window.clearTimeout(liveStatsTimer.current);
      liveStatsTimer.current = null;
    },
    []
  );
  const handleLiveQuery = useCallback(
    (ev: QueryRecord) => {
      addLive(ev);
      if (liveStatsTimer.current !== null) return;
      liveStatsTimer.current = window.setTimeout(() => {
        liveStatsTimer.current = null;
        void loadStats();
      }, LIVE_STATS_INTERVAL_MS);
    },
    [addLive, loadStats]
  );
  const wsConnected = useLiveQueries(handleLiveQuery, loadQueries);

  const handleTogglePause = () =>
    run('pause', async () => {
      if (!stats) return;
      const next = !stats.blocking_paused;
      try {
        await api.setPause(next);
        // Stats requested before the change would show the old state again.
        discardPending('stats');
        setStats((prev) => prev && { ...prev, blocking_paused: next });
        await loadStats();
        showToast(next ? 'DNS-Blocking pausiert' : 'DNS-Blocking aktiviert');
      } catch (e) {
        reportError(e, 'Blocking-Status konnte nicht geändert werden.');
      }
    });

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
    <div className="min-h-screen bg-paper text-ink">
      <AdminHeader
        tab={tab}
        onTabChange={setTab}
        stats={stats}
        statsFailed={Boolean(loadErrors.stats)}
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
              queries={queryLog.rows}
              search={queryLog.search}
              onSearchChange={queryLog.setSearch}
              statusFilter={queryLog.statusFilter}
              onStatusFilterChange={queryLog.setStatusFilter}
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
          <SettingsTab
            upstreamDraft={upstreamDraft}
            setUpstreamDraft={setUpstreamDraft}
            onSaved={loadStats}
            onUnauthorized={onUnauthorized}
            showToast={showToast}
          />
        )}
      </main>

      <Toast toast={toast} />
    </div>
  );
}

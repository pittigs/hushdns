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
import SettingsTab from './SettingsTab';
import AdminHeader, { AdminTab } from './admin/AdminHeader';
import BypassesTab from './admin/BypassesTab';
import DashboardTab from './admin/DashboardTab';
import ListsTab from './admin/ListsTab';
import QueryLogTab from './admin/QueryLogTab';
import RulesTab from './admin/RulesTab';
import Toast from './admin/Toast';
import { useLiveQueries } from './admin/useLiveQueries';
import { useToast } from './admin/useToast';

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
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('all');
  const { toast, showToast } = useToast();

  const handleApiError = useCallback(
    (err: unknown) => {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
      }
    },
    [onUnauthorized],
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
    [loadStats],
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
      handleApiError(e);
    }
  };

  const handleLogout = async () => {
    await api.logoutAdmin();
    onUnauthorized();
  };

  const reloadRulesAndStats = useCallback(
    () => Promise.all([loadRules(), loadStats()]),
    [loadRules, loadStats],
  );
  const reloadBypassesAndStats = useCallback(
    () => Promise.all([loadBypassData(), loadStats()]),
    [loadBypassData, loadStats],
  );

  const pendingCount =
    stats?.pending_requests_count ?? bypassRequests.filter((r) => r.status === 'pending').length;
  const ctx = { showToast, handleApiError };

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
      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {tab === 'dashboard' && stats && <DashboardTab stats={stats} />}

        {tab === 'bypasses' && (
          <BypassesTab
            bypassRequests={bypassRequests}
            activeBypasses={activeBypasses}
            knownClients={knownClients}
            onChanged={reloadBypassesAndStats}
            {...ctx}
          />
        )}

        {tab === 'logs' && (
          <QueryLogTab
            queries={queries}
            search={search}
            onSearchChange={setSearch}
            statusFilter={statusFilter}
            onStatusFilterChange={setStatusFilter}
            onRulesChanged={reloadRulesAndStats}
            {...ctx}
          />
        )}

        {tab === 'rules' && <RulesTab rules={rules} onChanged={reloadRulesAndStats} {...ctx} />}

        {tab === 'lists' && (
          <ListsTab lists={lists} reloadLists={loadLists} reloadStats={loadStats} {...ctx} />
        )}

        {tab === 'settings' && (
          <SettingsTab onSaved={loadStats} onUnauthorized={onUnauthorized} showToast={showToast} />
        )}
      </main>

      <Toast toast={toast} />
    </div>
  );
}

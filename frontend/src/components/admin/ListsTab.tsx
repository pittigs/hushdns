import React, { useState } from 'react';
import { Plus, RefreshCw, Trash2 } from 'lucide-react';
import { api, BlocklistRecord } from '../../api';
import type { AdminTabContext } from './types';

interface ListsTabProps extends AdminTabContext {
  lists: BlocklistRecord[];
  reloadLists: () => Promise<unknown>;
  reloadStats: () => Promise<unknown>;
}

export default function ListsTab({
  lists,
  reloadLists,
  reloadStats,
  showToast,
  reportError,
}: ListsTabProps) {
  const [newListName, setNewListName] = useState('');
  const [newListUrl, setNewListUrl] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  const reloadAll = () => Promise.all([reloadLists(), reloadStats()]);

  const handleAddList = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newListName.trim() || !newListUrl.trim()) return;
    try {
      await api.addList(newListName.trim(), newListUrl.trim());
      setNewListName('');
      setNewListUrl('');
      await reloadAll();
      showToast('Blockliste hinzugefügt & geladen');
    } catch (e) {
      reportError(e, 'Blockliste konnte nicht hinzugefügt werden');
    }
  };

  const handleToggleList = async (id: number, enabled: boolean) => {
    try {
      await api.toggleList(id, enabled);
      await reloadLists();
      showToast('Blockliste aktualisiert');
    } catch (e) {
      reportError(e, 'Blockliste konnte nicht aktualisiert werden.');
    }
  };

  const handleDeleteList = async (id: number) => {
    try {
      await api.deleteList(id);
      await reloadAll();
      showToast('Blockliste gelöscht');
    } catch (e) {
      reportError(e, 'Blockliste konnte nicht gelöscht werden.');
    }
  };

  const handleRefreshLists = async () => {
    setRefreshing(true);
    try {
      const res = await api.refreshLists();
      await reloadAll();
      showToast(res.message);
    } catch (e) {
      reportError(e, 'Blocklisten konnten nicht aktualisiert werden.');
    } finally {
      setRefreshing(false);
    }
  };

  return (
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
        <label htmlFor="new-list-name" className="sr-only">
          Name der Blockliste
        </label>
        <input
          id="new-list-name"
          type="text"
          value={newListName}
          onChange={(e) => setNewListName(e.target.value)}
          placeholder="Name (z. B. HaGeZi Threat Intelligence)"
          className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none sm:col-span-4"
        />
        <label htmlFor="new-list-url" className="sr-only">
          URL der Blockliste
        </label>
        <input
          id="new-list-url"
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
        {lists.length === 0 && (
          <p className="rounded-2xl border border-slate-800 bg-slate-900/60 px-4 py-8 text-center text-sm text-slate-400">
            Noch keine Blocklisten hinzugefügt.
          </p>
        )}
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
                aria-label={`Blockliste ${list.name} aktiv`}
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
                aria-label={`Blockliste ${list.name} löschen`}
              >
                <Trash2 className="h-4 w-4" />
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

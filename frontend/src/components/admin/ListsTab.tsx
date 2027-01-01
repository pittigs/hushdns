import React, { useState } from 'react';
import { RefreshCw, Trash2 } from 'lucide-react';
import { api, BlocklistRecord } from '../../api';
import type { AdminTabContext } from './types';
import { useBusyKeys } from './useBusyKeys';
import { formatCount } from '../../format';
import { btnIconDanger, btnPrimary, btnSecondary, input, panel, warnBox } from '../ui';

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
  const [downloadWarning, setDownloadWarning] = useState<string | null>(null);
  const { isBusy, run } = useBusyKeys();
  const adding = isBusy('add');
  const refreshing = isBusy('refresh');

  const reloadAll = () => Promise.all([reloadLists(), reloadStats()]);

  const addList = async () => {
    if (!newListName.trim() || !newListUrl.trim()) return;
    setDownloadWarning(null);
    try {
      const res = await api.addList(newListName.trim(), newListUrl.trim());
      setNewListName('');
      setNewListUrl('');
      await reloadAll();
      if (res.failed?.length) {
        setDownloadWarning(
          `Blockliste hinzugefügt, aber der Download ist fehlgeschlagen: ${res.failed.join(', ')}`
        );
        return;
      }
      // Older servers do not report failed downloads: do not claim success then.
      showToast(res.failed ? 'Blockliste hinzugefügt & geladen' : 'Blockliste hinzugefügt');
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

  const refreshLists = async () => {
    setDownloadWarning(null);
    try {
      const res = await api.refreshLists();
      await reloadAll();
      if (res.failed?.length) {
        setDownloadWarning(
          `Nicht alle Blocklisten wurden aktualisiert. Download fehlgeschlagen: ${res.failed.join(', ')}`
        );
        return;
      }
      showToast(res.message);
    } catch (e) {
      reportError(e, 'Blocklisten konnten nicht aktualisiert werden.');
    }
  };

  const handleAddList = (e: React.FormEvent) => {
    e.preventDefault();
    void run('add', addList);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-base font-semibold text-ink">Remote-Blocklisten (Hosts / Adblock)</h2>
        <button onClick={() => void run('refresh', refreshLists)} disabled={refreshing} className={btnSecondary}>
          <RefreshCw
            className={`h-4 w-4 text-muted ${refreshing ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          {refreshing ? 'Aktualisiere…' : 'Alle Listen jetzt aktualisieren'}
        </button>
      </div>

      {downloadWarning && (
        <div role="alert" className={warnBox}>
          {downloadWarning}
        </div>
      )}

      <form onSubmit={handleAddList} className={`${panel} grid grid-cols-1 gap-3 p-4 sm:grid-cols-12`}>
        <label htmlFor="new-list-name" className="sr-only">
          Name der Blockliste
        </label>
        <input
          id="new-list-name"
          type="text"
          value={newListName}
          onChange={(e) => setNewListName(e.target.value)}
          placeholder="Name (z. B. HaGeZi Threat Intelligence)"
          className={`${input} sm:col-span-4`}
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
          className={`${input} font-mono placeholder:font-sans sm:col-span-6`}
        />
        <button type="submit" disabled={adding} className={`${btnPrimary} sm:col-span-2`}>
          {adding ? 'Lade…' : 'Hinzufügen'}
        </button>
      </form>

      {lists.length === 0 ? (
        <p className={`${panel} px-4 py-8 text-center text-sm text-muted`}>
          Noch keine Blocklisten hinzugefügt.
        </p>
      ) : (
        <ul className={`${panel} divide-y divide-line`}>
          {lists.map((list) => (
            <li key={list.id} className="flex flex-wrap items-center justify-between gap-4 px-4 py-3">
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                  <span className="font-medium text-ink">{list.name}</span>
                  <span className="text-sm text-muted">
                    <span className="font-mono tabular-nums text-ink">
                      {formatCount(list.rule_count)}
                    </span>{' '}
                    Einträge
                  </span>
                  {list.last_updated && (
                    <span className="text-sm text-muted">
                      Aktualisiert: {new Date(list.last_updated).toLocaleString('de-DE')}
                    </span>
                  )}
                </div>
                <p className="truncate font-mono text-sm text-muted">{list.url}</p>
              </div>

              <div className="flex items-center gap-3">
                <button
                  type="button"
                  role="switch"
                  aria-checked={list.enabled}
                  aria-label={`Blockliste ${list.name} aktiv`}
                  onClick={() => handleToggleList(list.id, !list.enabled)}
                  className="inline-flex items-center gap-2 rounded-md text-sm text-ink"
                >
                  <span
                    className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors ${
                      list.enabled ? 'border-brand bg-brand' : 'border-line bg-paper'
                    }`}
                  >
                    <span
                      className={`inline-block h-3.5 w-3.5 transform rounded-full transition-transform ${
                        list.enabled ? 'translate-x-[18px] bg-brand-contrast' : 'translate-x-0.5 bg-muted'
                      }`}
                    />
                  </span>
                  <span className="w-9 text-left">{list.enabled ? 'Aktiv' : 'Aus'}</span>
                </button>

                <button
                  onClick={() => handleDeleteList(list.id)}
                  className={btnIconDanger}
                  title="Löschen"
                  aria-label={`Blockliste ${list.name} löschen`}
                >
                  <Trash2 className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

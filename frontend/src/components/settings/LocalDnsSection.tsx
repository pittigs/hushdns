import React, { useState } from 'react';
import { AlertCircle, Loader2, Network, Plus, Trash2 } from 'lucide-react';
import { api, LocalDnsRecord, UnauthorizedError } from '../../api';
import type { ShowToast } from '../admin/useToast';
import { isLikelyIpv6, isValidIpv4 } from './settingsUtils';
import { describeApiError } from '../../errors';

interface LocalDnsSectionProps {
  localRecords: LocalDnsRecord[];
  setLocalRecords: React.Dispatch<React.SetStateAction<LocalDnsRecord[]>>;
  loadingLocalDns: boolean;
  onUnauthorized: () => void;
  showToast: ShowToast;
}

export default function LocalDnsSection({
  localRecords,
  setLocalRecords,
  loadingLocalDns,
  onUnauthorized,
  showToast,
}: LocalDnsSectionProps) {
  const [localDomain, setLocalDomain] = useState('');
  const [localType, setLocalType] = useState<'A' | 'AAAA'>('A');
  const [localValue, setLocalValue] = useState('');
  const [localTtl, setLocalTtl] = useState('300');
  const [localDnsError, setLocalDnsError] = useState<string | null>(null);
  const [addingLocalDns, setAddingLocalDns] = useState(false);
  const [deletingLocalId, setDeletingLocalId] = useState<number | null>(null);

  const handleAddLocalDns = async (e: React.FormEvent) => {
    e.preventDefault();
    const domain = localDomain.trim().replace(/\.$/, '');
    const value = localValue.trim();
    const ttlNumber = Number(localTtl.trim() || '300');

    if (!domain || /\s/.test(domain) || domain.includes('://')) {
      setLocalDnsError('Bitte einen gültigen Hostnamen eingeben (z. B. nas.home.arpa).');
      return;
    }
    if (localType === 'A' && !isValidIpv4(value)) {
      setLocalDnsError('Bitte eine gültige IPv4-Adresse für Typ A angeben (z. B. 192.168.1.10).');
      return;
    }
    if (localType === 'AAAA' && !isLikelyIpv6(value)) {
      setLocalDnsError('Bitte eine gültige IPv6-Adresse für Typ AAAA angeben (z. B. fd00::10).');
      return;
    }
    if (!Number.isInteger(ttlNumber) || ttlNumber < 1) {
      setLocalDnsError('Bitte eine gültige TTL in Sekunden (>= 1) angeben.');
      return;
    }

    setLocalDnsError(null);
    setAddingLocalDns(true);
    try {
      const created = await api.addLocalDns({
        domain,
        record_type: localType,
        value,
        ttl: ttlNumber,
      });
      setLocalRecords((prev) => {
        const filtered = prev.filter((item) => item.id !== created.id);
        return [created, ...filtered];
      });
      setLocalDomain('');
      setLocalValue('');
      setLocalTtl('300');
      showToast(`Lokaler DNS-Eintrag für ${created.domain} gespeichert`);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      const msg = describeApiError(err, 'Lokaler DNS-Eintrag konnte nicht gespeichert werden.');
      setLocalDnsError(msg);
      showToast(msg, true);
    } finally {
      setAddingLocalDns(false);
    }
  };

  const handleDeleteLocalDns = async (record: LocalDnsRecord) => {
    setDeletingLocalId(record.id);
    try {
      await api.deleteLocalDns(record.id);
      setLocalRecords((prev) => prev.filter((r) => r.id !== record.id));
      showToast(`Lokaler Eintrag für ${record.domain} entfernt`);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      showToast(describeApiError(err, 'Eintrag konnte nicht gelöscht werden.'), true);
    } finally {
      setDeletingLocalId(null);
    }
  };

  return (
    <section className="overflow-hidden rounded-2xl border border-slate-800 bg-slate-900/60">
      <div className="p-5 sm:p-6">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-indigo-500/15 text-indigo-400 ring-1 ring-indigo-500/30">
            <Network className="h-5 w-5" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Lokale DNS-Einträge (LAN-Hostnames)
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Löst lokale Hostnamen direkt ohne Upstream-Anfrage auf interne IP-Adressen auf.
            </p>
          </div>
        </div>

        <form onSubmit={handleAddLocalDns} className="mt-5 space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
            <div className="sm:col-span-4">
              <label
                htmlFor="local-dns-domain"
                className="mb-1 block text-xs font-medium text-slate-400"
              >
                Domain
              </label>
              <input
                id="local-dns-domain"
                type="text"
                value={localDomain}
                onChange={(e) => {
                  setLocalDomain(e.target.value);
                  if (localDnsError) setLocalDnsError(null);
                }}
                placeholder="z. B. nas.home.arpa"
                className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="local-dns-type"
                className="mb-1 block text-xs font-medium text-slate-400"
              >
                Typ
              </label>
              <select
                id="local-dns-type"
                value={localType}
                onChange={(e) => {
                  setLocalType(e.target.value as 'A' | 'AAAA');
                  if (localDnsError) setLocalDnsError(null);
                }}
                className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-200 focus:border-emerald-500 focus:outline-none"
              >
                <option value="A">A</option>
                <option value="AAAA">AAAA</option>
              </select>
            </div>

            <div className="sm:col-span-3">
              <label
                htmlFor="local-dns-value"
                className="mb-1 block text-xs font-medium text-slate-400"
              >
                IP-Adresse
              </label>
              <input
                id="local-dns-value"
                type="text"
                value={localValue}
                onChange={(e) => {
                  setLocalValue(e.target.value);
                  if (localDnsError) setLocalDnsError(null);
                }}
                placeholder={localType === 'AAAA' ? 'z. B. fd00::10' : 'z. B. 192.168.1.10'}
                className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div className="sm:col-span-1">
              <label
                htmlFor="local-dns-ttl"
                className="mb-1 block text-xs font-medium text-slate-400"
              >
                TTL
              </label>
              <input
                id="local-dns-ttl"
                type="number"
                min={1}
                value={localTtl}
                onChange={(e) => {
                  setLocalTtl(e.target.value);
                  if (localDnsError) setLocalDnsError(null);
                }}
                placeholder="300"
                className="w-full rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-2 font-mono text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            <div className="flex items-end sm:col-span-2">
              <button
                type="submit"
                disabled={addingLocalDns}
                className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
              >
                {addingLocalDns ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <Plus className="h-4 w-4" />
                )}
                Hinzufügen
              </button>
            </div>
          </div>

          {localDnsError && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{localDnsError}</span>
            </div>
          )}
        </form>
      </div>

      <div className="overflow-x-auto border-t border-slate-800">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-slate-800 bg-slate-900 text-xs uppercase text-slate-400">
            <tr>
              <th className="px-4 py-3">Domain</th>
              <th className="px-4 py-3">Typ</th>
              <th className="px-4 py-3">IP-Adresse</th>
              <th className="px-4 py-3">TTL</th>
              <th className="px-4 py-3">Erstellt</th>
              <th className="px-4 py-3 text-right">Entfernen</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {loadingLocalDns ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                  Lade lokale DNS-Einträge…
                </td>
              </tr>
            ) : localRecords.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-400">
                  Noch keine lokalen DNS-Einträge konfiguriert.
                </td>
              </tr>
            ) : (
              localRecords.map((record) => (
                <tr key={record.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3 font-mono text-xs text-slate-100">{record.domain}</td>
                  <td className="px-4 py-3">
                    <span
                      className={`inline-flex rounded-full px-2.5 py-0.5 font-mono text-xs font-medium ring-1 ${
                        record.record_type === 'AAAA'
                          ? 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/30'
                          : 'bg-sky-500/15 text-sky-300 ring-sky-500/30'
                      }`}
                    >
                      {record.record_type}
                    </span>
                  </td>
                  <td className="px-4 py-3 font-mono text-xs text-emerald-300">{record.value}</td>
                  <td className="px-4 py-3 font-mono text-xs text-slate-300">{record.ttl} s</td>
                  <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-400">
                    {new Date(record.created_at).toLocaleString('de-DE')}
                  </td>
                  <td className="px-4 py-3 text-right">
                    <button
                      type="button"
                      onClick={() => void handleDeleteLocalDns(record)}
                      disabled={deletingLocalId === record.id}
                      title="Eintrag entfernen"
                      aria-label={`Lokalen Eintrag ${record.domain} entfernen`}
                      className="rounded-md p-1.5 text-slate-400 transition hover:bg-slate-800 hover:text-rose-400 disabled:opacity-40"
                    >
                      {deletingLocalId === record.id ? (
                        <Loader2 className="h-4 w-4 animate-spin" />
                      ) : (
                        <Trash2 className="h-4 w-4" />
                      )}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}

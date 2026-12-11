import React, { useState } from 'react';
import { Loader2, Trash2 } from 'lucide-react';
import { api, LocalDnsRecord, UnauthorizedError } from '../../api';
import type { ShowToast } from '../admin/useToast';
import { isLikelyIpv6, isValidIpv4 } from './settingsUtils';
import { describeApiError } from '../../errors';
import { formatCount } from '../../format';
import {
  btnIconDanger,
  btnPrimary,
  errorBox,
  h2,
  input,
  label,
  lead,
  panel,
  table,
  tbody,
  td,
  th,
  thead,
} from '../ui';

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
    <section className={panel} aria-labelledby="local-dns-heading">
      <div className="border-b border-line px-4 py-3">
        <h2 id="local-dns-heading" className={h2}>
          Lokale DNS-Einträge (LAN-Hostnames)
        </h2>
        <p className={lead}>
          Löst lokale Hostnamen direkt ohne Upstream-Anfrage auf interne IP-Adressen auf.
        </p>
      </div>
      <div className="px-4 py-4">
        <form onSubmit={handleAddLocalDns} className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-12">
            <div className="sm:col-span-4">
              <label
                htmlFor="local-dns-domain"
                className={label}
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
                className={`${input} w-full font-mono placeholder:font-sans`}
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="local-dns-type"
                className={label}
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
                className={`${input} w-full`}
              >
                <option value="A">A</option>
                <option value="AAAA">AAAA</option>
              </select>
            </div>

            <div className="sm:col-span-3">
              <label
                htmlFor="local-dns-value"
                className={label}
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
                className={`${input} w-full font-mono placeholder:font-sans`}
              />
            </div>

            <div className="sm:col-span-1">
              <label
                htmlFor="local-dns-ttl"
                className={label}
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
                className={`${input} w-full px-2.5 font-mono tabular-nums`}
              />
            </div>

            <div className="flex items-end sm:col-span-2">
              <button
                type="submit"
                disabled={addingLocalDns}
                className={`${btnPrimary} w-full`}
              >
                {addingLocalDns && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                Hinzufügen
              </button>
            </div>
          </div>

          {localDnsError && (
            <div role="alert" className={errorBox}>
              <span>{localDnsError}</span>
            </div>
          )}
        </form>
      </div>

      <div className="overflow-x-auto border-t border-line">
        <table className={table}>
          <thead className={thead}>
            <tr>
              <th className={th}>Domain</th>
              <th className={th}>Typ</th>
              <th className={th}>IP-Adresse</th>
              <th className={th}>TTL</th>
              <th className={th}>Erstellt</th>
              <th className={`${th} text-right`}>Entfernen</th>
            </tr>
          </thead>
          <tbody className={tbody}>
            {loadingLocalDns ? (
              <tr>
                <td colSpan={6} className="px-4 py-6 text-center text-muted">
                  Lade lokale DNS-Einträge…
                </td>
              </tr>
            ) : localRecords.length === 0 ? (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-muted">
                  Noch keine lokalen DNS-Einträge konfiguriert.
                </td>
              </tr>
            ) : (
              localRecords.map((record) => (
                <tr key={record.id} className="hover:bg-paper/60">
                  <td className={`${td} font-mono text-ink`}>{record.domain}</td>
                  <td className={`${td} font-mono text-muted`}>{record.record_type}</td>
                  <td className={`${td} font-mono text-ink`}>{record.value}</td>
                  <td className={`${td} whitespace-nowrap font-mono tabular-nums text-muted`}>
                    {formatCount(record.ttl)}&nbsp;s
                  </td>
                  <td className={`${td} whitespace-nowrap text-muted`}>
                    {new Date(record.created_at).toLocaleString('de-DE')}
                  </td>
                  <td className={`${td} py-1.5 text-right`}>
                    <button
                      type="button"
                      onClick={() => void handleDeleteLocalDns(record)}
                      disabled={deletingLocalId === record.id}
                      title="Eintrag entfernen"
                      aria-label={`Lokalen Eintrag ${record.domain} entfernen`}
                      className={btnIconDanger}
                    >
                      {deletingLocalId === record.id ? (
                        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      ) : (
                        <Trash2 className="h-4 w-4" aria-hidden="true" />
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

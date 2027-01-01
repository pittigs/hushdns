import React, { useEffect, useState } from 'react';
import { api, BypassRequest, ClientBypass, HttpError, KnownClient } from '../../api';
import { formatRemaining } from '../UserPortal';
import {
  INVALID_DURATION_MESSAGE,
  isValidBypassDuration,
  MAX_BYPASS_MINUTES,
} from './bypassDuration';
import DirectBypassForm from './DirectBypassForm';
import type { AdminTabContext } from './types';
import { useBusyKeys } from './useBusyKeys';
import StatusDot from '../StatusDot';
import {
  badge,
  btnDangerSm,
  btnPrimarySm,
  btnSecondarySm,
  h2,
  input,
  lead,
  panel,
  panelHeader,
  table,
  tbody,
  td,
  th,
  thead,
} from '../ui';

interface BypassesTabProps extends AdminTabContext {
  bypassRequests: BypassRequest[];
  activeBypasses: ClientBypass[];
  knownClients: KnownClient[];
  /** Reload bypass data + stats after a change. */
  onChanged: () => Promise<unknown>;
}

export default function BypassesTab({
  bypassRequests,
  activeBypasses,
  knownClients,
  onChanged,
  showToast,
  reportError,
}: BypassesTabProps) {
  const [approveDurations, setApproveDurations] = useState<Record<number, number>>({});
  const { isBusy, run } = useBusyKeys();
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const tick = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(tick);
  }, []);

  const pendingRequests = bypassRequests.filter((r) => r.status === 'pending');
  const decidedRequests = bypassRequests.filter((r) => r.status !== 'pending');

  // 409: the request was already approved/rejected (another tab, a double click).
  // Say so plainly and reload, so the list shows the real state.
  const handleAlreadyDecided = async (e: unknown, req: BypassRequest): Promise<boolean> => {
    if (!(e instanceof HttpError) || e.status !== 409) return false;
    await onChanged();
    showToast(`Anfrage #${req.id} wurde bereits bearbeitet. Liste aktualisiert.`);
    return true;
  };

  const handleApproveRequest = async (req: BypassRequest) => {
    const mins = approveDurations[req.id] ?? req.duration_minutes;
    if (!isValidBypassDuration(mins)) {
      showToast(INVALID_DURATION_MESSAGE, true);
      return;
    }
    try {
      const bypass = await api.approveBypassRequest(req.id, { duration_minutes: mins });
      await onChanged();
      // The server decides when it ends, so show its answer instead of the input.
      showToast(
        bypass.expires_at
          ? `Anfrage #${req.id} genehmigt bis ${formatDateTime(bypass.expires_at)}`
          : `Anfrage #${req.id} genehmigt`
      );
    } catch (e) {
      if (await handleAlreadyDecided(e, req)) return;
      reportError(e, 'Anfrage konnte nicht genehmigt werden.');
    }
  };

  const handleRejectRequest = async (req: BypassRequest) => {
    try {
      await api.rejectBypassRequest(req.id);
      await onChanged();
      showToast(`Anfrage #${req.id} abgelehnt`);
    } catch (e) {
      if (await handleAlreadyDecided(e, req)) return;
      reportError(e, 'Anfrage konnte nicht abgelehnt werden.');
    }
  };

  const handleRevokeBypass = async (id: number) => {
    try {
      await api.revokeBypass(id);
      await onChanged();
      showToast('Freigabe sofort widerrufen');
    } catch (e) {
      reportError(e, 'Freigabe konnte nicht widerrufen werden.');
    }
  };

  return (
    <div className="space-y-5">
      {/* Pending user requests */}
      <section className={panel} aria-labelledby="pending-heading">
        <div className={panelHeader}>
          <div>
            <h2 id="pending-heading" className={h2}>
              Offene Nutzer-Anfragen
            </h2>
            <p className={lead}>
              Nutzer können im Portal eine zeitlich begrenzte Ausnahme für IP + MAC anfragen.
            </p>
          </div>
          {pendingRequests.length > 0 && (
            <StatusDot tone="warn">
              <span className="font-mono tabular-nums">{pendingRequests.length}</span> offen
            </StatusDot>
          )}
        </div>

        {pendingRequests.length === 0 ? (
          <p className="px-4 py-4 text-sm text-muted">
            Aktuell liegen keine offenen Ausnahme-Anfragen vor.
          </p>
        ) : (
          <ul className="divide-y divide-line">
            {pendingRequests.map((req) => {
              const chosenDuration = approveDurations[req.id] ?? req.duration_minutes;
              return (
                <li
                  key={req.id}
                  className="flex flex-wrap items-center justify-between gap-4 px-4 py-3"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-sm font-medium text-ink">
                        {req.client_ip}
                      </span>
                      {req.client_mac && (
                        <span className="font-mono text-sm text-muted">{req.client_mac}</span>
                      )}
                      {req.client_mac && req.mac_verified === false && <UnverifiedMacBadge />}
                      {req.device_name && <span className={badge('text-ink')}>{req.device_name}</span>}
                    </div>
                    <p className="text-sm text-muted">
                      Grund: <span className="text-ink">{req.reason || '—'}</span> · Gewünscht:{' '}
                      <span className="font-mono tabular-nums">{req.duration_minutes}</span> Min ·{' '}
                      {new Date(req.created_at).toLocaleString('de-DE')}
                    </p>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <div className="flex items-center gap-1.5">
                      <label htmlFor={`approve-duration-${req.id}`} className="sr-only">
                        Freigabedauer für Anfrage #{req.id} in Minuten
                      </label>
                      <input
                        id={`approve-duration-${req.id}`}
                        type="number"
                        min={1}
                        max={MAX_BYPASS_MINUTES}
                        value={chosenDuration}
                        onChange={(e) =>
                          setApproveDurations((prev) => ({
                            ...prev,
                            [req.id]: Number(e.target.value),
                          }))
                        }
                        className={`${input} h-[30px] w-20 py-0 font-mono tabular-nums`}
                      />
                      <span className="text-sm text-muted">Min</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void run(`decide-${req.id}`, () => handleApproveRequest(req))}
                      disabled={isBusy(`decide-${req.id}`)}
                      aria-label={`Genehmigen: Anfrage #${req.id} von ${req.client_ip}`}
                      className={btnPrimarySm}
                    >
                      Genehmigen
                    </button>
                    <button
                      type="button"
                      onClick={() => void run(`decide-${req.id}`, () => handleRejectRequest(req))}
                      disabled={isBusy(`decide-${req.id}`)}
                      aria-label={`Ablehnen: Anfrage #${req.id} von ${req.client_ip}`}
                      className={btnSecondarySm}
                    >
                      Ablehnen
                    </button>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {/* Admin direct bypass form + LAN client quick-fill */}
      <DirectBypassForm
        knownClients={knownClients}
        onCreated={onChanged}
        showToast={showToast}
        reportError={reportError}
      />

      {/* Active bypasses */}
      <section className={panel} aria-labelledby="active-bypasses-heading">
        <h2 id="active-bypasses-heading" className={`${h2} border-b border-line px-4 py-3`}>
          Aktive Client-Freigaben ({activeBypasses.length})
        </h2>
        <div className="overflow-x-auto">
          <table className={table}>
            <thead className={thead}>
              <tr>
                <th className={th}>IP-Adresse</th>
                <th className={th}>MAC-Adresse</th>
                <th className={th}>Gerät / Grund</th>
                <th className={th}>Quelle</th>
                <th className={th}>Restzeit</th>
                <th className={`${th} text-right`}>Widerrufen</th>
              </tr>
            </thead>
            <tbody className={tbody}>
              {activeBypasses.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-muted">
                    Keine aktiven Client-Freigaben.
                  </td>
                </tr>
              ) : (
                activeBypasses.map((b) => (
                  <tr key={b.id} className="hover:bg-paper/60">
                    <td className={`${td} font-mono text-ink`}>{b.client_ip || '—'}</td>
                    <td className={`${td} font-mono text-muted`}>{b.client_mac || '—'}</td>
                    <td className={`${td} text-ink`}>
                      {[b.device_name, b.reason].filter(Boolean).join(' — ') || '—'}
                    </td>
                    <td className={`${td} text-muted`}>
                      {b.created_by === 'admin' ? 'Admin' : 'Anfrage'}
                    </td>
                    <td className={`${td} whitespace-nowrap font-mono tabular-nums text-warn`}>
                      {formatRemaining(b.expires_at, nowMs)}
                      {b.expires_at && (
                        <div className="text-xs text-muted">bis {formatDateTime(b.expires_at)}</div>
                      )}
                    </td>
                    <td className={`${td} text-right`}>
                      <button
                        type="button"
                        onClick={() => void run(`revoke-${b.id}`, () => handleRevokeBypass(b.id))}
                        disabled={isBusy(`revoke-${b.id}`)}
                        aria-label={`Sofort widerrufen: Freigabe für ${b.client_ip || b.client_mac || b.id}`}
                        className={`${btnDangerSm} whitespace-nowrap`}
                      >
                        Sofort widerrufen
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Recently decided requests */}
      {decidedRequests.length > 0 && (
        <section className={panel} aria-labelledby="decided-heading">
          <h3 id="decided-heading" className="border-b border-line px-4 py-3 text-sm font-semibold text-ink">
            Verlauf entschiedener Anfragen
          </h3>
          <ul className="divide-y divide-line text-sm text-muted">
            {decidedRequests.slice(0, 10).map((r) => (
              <li key={r.id} className="flex flex-wrap items-center justify-between gap-2 px-4 py-2">
                <span>
                  <span className="font-mono text-ink">{r.client_ip}</span>
                  {r.client_mac ? (
                    <span className="font-mono"> ({r.client_mac})</span>
                  ) : (
                    ''
                  )}{' '}
                  · <span className="font-mono tabular-nums">{r.duration_minutes}</span> Min ·{' '}
                  {r.reason || 'ohne Grund'}
                </span>
                {r.status === 'approved' ? (
                  <StatusDot tone="ok">Genehmigt</StatusDot>
                ) : (
                  <StatusDot tone="danger">Abgelehnt</StatusDot>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function formatDateTime(iso: string): string {
  return new Date(iso).toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' });
}

/** Shown when the request's MAC was entered by the client instead of read from the ARP table. */
export function UnverifiedMacBadge() {
  return (
    <span
      title="Diese MAC-Adresse wurde vom Gerät selbst angegeben und nicht in der ARP-Tabelle des Servers gefunden. Bitte vor dem Genehmigen prüfen."
      className="inline-flex items-center rounded border border-warn/50 px-1.5 py-px text-xs font-medium text-warn"
    >
      MAC unverifiziert
    </span>
  );
}

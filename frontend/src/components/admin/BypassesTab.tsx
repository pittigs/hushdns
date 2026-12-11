import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, Clock, Trash2, X } from 'lucide-react';
import { api, BypassRequest, ClientBypass, HttpError, KnownClient } from '../../api';
import { formatRemaining } from '../UserPortal';
import DirectBypassForm from './DirectBypassForm';
import type { AdminTabContext } from './types';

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
    try {
      await api.approveBypassRequest(req.id, { duration_minutes: mins });
      await onChanged();
      showToast(`Anfrage #${req.id} für ${mins} Min genehmigt`);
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
    <div className="space-y-6">
      {/* Pending User Requests */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
        <div className="mb-4 flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Offene Nutzer-Anfragen</h2>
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
          <p className="py-4 text-sm text-slate-400">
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
                      {req.client_mac && req.mac_verified === false && <UnverifiedMacBadge />}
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
                      <label htmlFor={`approve-duration-${req.id}`} className="sr-only">
                        Freigabedauer für Anfrage #{req.id} in Minuten
                      </label>
                      <input
                        id={`approve-duration-${req.id}`}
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
                      aria-label={`Genehmigen: Anfrage #${req.id} von ${req.client_ip}`}
                      className="inline-flex items-center gap-1 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
                    >
                      <Check className="h-3.5 w-3.5" /> Genehmigen
                    </button>
                    <button
                      onClick={() => handleRejectRequest(req)}
                      aria-label={`Ablehnen: Anfrage #${req.id} von ${req.client_ip}`}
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
      <DirectBypassForm
        knownClients={knownClients}
        onCreated={onChanged}
        showToast={showToast}
        reportError={reportError}
      />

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
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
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
                        aria-label={`Sofort widerrufen: Freigabe für ${b.client_ip || b.client_mac || b.id}`}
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
                <span className={r.status === 'approved' ? 'text-emerald-400' : 'text-rose-400'}>
                  {r.status === 'approved' ? 'Genehmigt' : 'Abgelehnt'}
                </span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

/** Shown when the request's MAC was entered by the client instead of read from the ARP table. */
export function UnverifiedMacBadge() {
  return (
    <span
      title="Diese MAC-Adresse wurde vom Gerät selbst angegeben und nicht in der ARP-Tabelle des Servers gefunden. Bitte vor dem Genehmigen prüfen."
      className="inline-flex items-center gap-1 rounded bg-amber-500/15 px-2 py-0.5 text-xs font-medium text-amber-300 ring-1 ring-amber-500/30"
    >
      <AlertTriangle className="h-3 w-3" aria-hidden="true" />
      MAC unverifiziert
    </span>
  );
}

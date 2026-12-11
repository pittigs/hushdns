import React, { useCallback, useEffect, useState } from 'react';
import {
  Shield,
  ShieldCheck,
  ShieldOff,
  Clock,
  Lock,
  Laptop,
  Send,
  CheckCircle2,
  XCircle,
  Hourglass,
  Wifi,
} from 'lucide-react';
import { api, PublicMeResponse } from '../api';
import { describeApiError } from '../errors';

interface UserPortalProps {
  onOpenAdmin: () => void;
}

const PRESET_MINUTES = [5, 15, 30, 60];

export function formatRemaining(expiresAt: string | null, nowMs: number): string {
  if (!expiresAt) return 'Unbefristet';
  const diffSec = Math.max(0, Math.floor((new Date(expiresAt).getTime() - nowMs) / 1000));
  if (diffSec === 0) return 'Abgelaufen';
  const h = Math.floor(diffSec / 3600);
  const m = Math.floor((diffSec % 3600) / 60);
  const s = diffSec % 60;
  if (h > 0) {
    return `${h}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
  }
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

export default function UserPortal({ onOpenAdmin }: UserPortalProps) {
  const [me, setMe] = useState<PublicMeResponse | null>(null);
  const [duration, setDuration] = useState<number>(15);
  const [deviceName, setDeviceName] = useState('');
  const [reason, setReason] = useState('');
  const [manualMac, setManualMac] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const loadMe = useCallback(async () => {
    try {
      const data = await api.getPublicMe();
      setMe(data);
      setLoadError(null);
    } catch (err) {
      // Keep showing the last known status, but say that it may be outdated.
      setLoadError(describeApiError(err, 'Gerätestatus konnte nicht geladen werden.'));
    }
  }, []);

  useEffect(() => {
    loadMe();
    const poll = setInterval(loadMe, 5000);
    const tick = setInterval(() => setNowMs(Date.now()), 1000);
    return () => {
      clearInterval(poll);
      clearInterval(tick);
    };
  }, [loadMe]);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3500);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (duration < 1 || duration > 1440) {
      setError('Bitte eine Dauer zwischen 1 und 1440 Minuten angeben.');
      return;
    }

    setSubmitting(true);
    try {
      await api.createPublicBypassRequest({
        duration_minutes: duration,
        device_name: deviceName.trim() || undefined,
        reason: reason.trim() || undefined,
        client_mac: !me?.client_mac && manualMac.trim() ? manualMac.trim() : undefined,
      });
      setReason('');
      await loadMe();
      showToast('Ausnahme-Anfrage an den Admin gesendet!');
    } catch (err) {
      const msg = err instanceof Error ? err.message : '';
      if (msg.includes('429')) {
        setError('Es sind bereits 3 offene Anfragen für deine IP vorhanden.');
      } else if (msg.includes('400')) {
        setError('Ungültige Eingabe (z. B. MAC-Format aa:bb:cc:dd:ee:ff prüfen).');
      } else {
        setError('Anfrage konnte nicht gesendet werden.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const hasActiveBypass = Boolean(
    me?.active_bypass &&
    (!me.active_bypass.expires_at || new Date(me.active_bypass.expires_at).getTime() > nowMs)
  );

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-20 border-b border-slate-800/80 bg-slate-950/90 backdrop-blur">
        <div className="mx-auto flex max-w-4xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h1 className="text-lg font-semibold tracking-tight">DNS Blocker</h1>
                <span className="rounded-full bg-slate-800 px-2 py-0.5 text-xs font-medium text-slate-300">
                  Nutzer-Portal
                </span>
              </div>
              <p className="text-xs text-slate-400">Gerätestatus & temporäre Blocklist-Ausnahme</p>
            </div>
          </div>

          <button
            onClick={onOpenAdmin}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm font-medium text-slate-200 transition hover:border-emerald-500/40 hover:bg-slate-800"
          >
            <Lock className="h-4 w-4 text-emerald-400" />
            Admin-Panel
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-4xl space-y-6 px-4 py-6 sm:px-6">
        {loadError && (
          <div
            role="alert"
            className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-200"
          >
            {loadError}
            {me ? ' Angezeigt wird der zuletzt bekannte Stand.' : ''} Es wird automatisch erneut versucht.
          </div>
        )}

        {/* Device Status Hero Card */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="flex items-center gap-3">
              <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-sky-500/15 text-sky-400 ring-1 ring-sky-500/30">
                <Laptop className="h-5 w-5" />
              </div>
              <div>
                <h2 className="text-base font-semibold text-slate-100">Dein Gerät im Netzwerk</h2>
                <p className="text-xs text-slate-400">
                  Automatisch über Netzwerkverbindung & ARP-Cache erkannt
                </p>
              </div>
            </div>

            {/* Live Status Pill */}
            {me?.global_paused ? (
              <span className="inline-flex items-center gap-2 rounded-full bg-amber-500/15 px-3.5 py-1.5 text-xs font-medium text-amber-300 ring-1 ring-amber-500/30">
                <ShieldOff className="h-4 w-4" />
                Global pausiert
              </span>
            ) : hasActiveBypass && me?.active_bypass ? (
              <span className="inline-flex items-center gap-2 rounded-full bg-amber-500/15 px-3.5 py-1.5 text-xs font-medium text-amber-300 ring-1 ring-amber-500/30">
                <Clock className="h-4 w-4" />
                Freigabe aktiv • Restzeit{' '}
                <span className="font-mono font-semibold">
                  {formatRemaining(me.active_bypass.expires_at, nowMs)}
                </span>
              </span>
            ) : (
              <span className="inline-flex items-center gap-2 rounded-full bg-emerald-500/15 px-3.5 py-1.5 text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30">
                <ShieldCheck className="h-4 w-4" />
                Schutz aktiv
              </span>
            )}
          </div>

          <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <div className="text-xs font-medium uppercase tracking-wider text-slate-400">
                Erkannte IP-Adresse
              </div>
              <div className="mt-1.5 font-mono text-lg font-semibold text-slate-100">
                {me?.client_ip ?? 'Wird ermittelt…'}
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium uppercase tracking-wider text-slate-400">
                  Erkannte MAC-Adresse
                </span>
                <Wifi className="h-3.5 w-3.5 text-slate-400" />
              </div>
              {me?.client_mac ? (
                <div className="mt-1.5 font-mono text-lg font-semibold text-emerald-300">
                  {me.client_mac}
                </div>
              ) : (
                <div className="mt-1.5 flex items-center gap-2">
                  <span className="rounded-md bg-slate-800 px-2 py-1 text-xs text-slate-300">
                    Nicht verfügbar (Localhost / geroutetes Netz)
                  </span>
                </div>
              )}
            </div>
          </div>

          {hasActiveBypass && me?.active_bypass && (
            <div className="mt-4 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200">
              <strong>Hinweis:</strong> Für dein Gerät ist aktuell eine Blocklist-Ausnahme aktiv
              {me.active_bypass.reason ? ` (${me.active_bypass.reason})` : ''}. DNS-Anfragen werden
              direkt aufgelöst.
            </div>
          )}
        </section>

        {/* Bypass Request Form */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
          <h2 className="text-base font-semibold text-slate-100">Temporäre Ausnahme anfragen</h2>
          <p className="mt-1 text-xs text-slate-400">
            Falls eine benötigte Seite oder App blockiert wird, kannst du beim Administrator eine
            zeitlich begrenzte Freigabe für deine IP- und MAC-Adresse anfordern.
          </p>

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            <div>
              <label
                htmlFor="portal-duration"
                className="mb-2 block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Gewünschte Dauer (Minuten)
              </label>
              <div className="flex flex-wrap items-center gap-2">
                {PRESET_MINUTES.map((mins) => (
                  <button
                    key={mins}
                    type="button"
                    onClick={() => setDuration(mins)}
                    aria-pressed={duration === mins}
                    className={`rounded-lg px-3.5 py-2 text-sm font-medium transition ${
                      duration === mins
                        ? 'bg-emerald-500 text-slate-950'
                        : 'border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
                    }`}
                  >
                    {mins} Min
                  </button>
                ))}
                <div className="flex items-center gap-2">
                  <input
                    id="portal-duration"
                    type="number"
                    min={1}
                    max={1440}
                    value={duration}
                    onChange={(e) => setDuration(Number(e.target.value))}
                    className="w-24 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 focus:border-emerald-500 focus:outline-none"
                  />
                  <span className="text-xs text-slate-400">Min (max. 1440)</span>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="portal-device-name"
                  className="mb-1.5 block text-xs font-medium text-slate-400"
                >
                  Gerätename (optional)
                </label>
                <input
                  id="portal-device-name"
                  type="text"
                  value={deviceName}
                  onChange={(e) => setDeviceName(e.target.value)}
                  placeholder="z. B. Sebastians MacBook"
                  className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="portal-mac"
                  className="mb-1.5 block text-xs font-medium text-slate-400"
                >
                  MAC-Adresse {me?.client_mac ? '(automatisch erkannt)' : '(optional)'}
                </label>
                <input
                  id="portal-mac"
                  type="text"
                  value={me?.client_mac ?? manualMac}
                  onChange={(e) => setManualMac(e.target.value)}
                  readOnly={Boolean(me?.client_mac)}
                  placeholder="aa:bb:cc:dd:ee:ff"
                  className={`w-full rounded-lg border border-slate-800 px-3 py-2 font-mono text-sm focus:outline-none ${
                    me?.client_mac
                      ? 'bg-slate-900 text-emerald-300 cursor-not-allowed'
                      : 'bg-slate-950 text-slate-100 placeholder:text-slate-500 focus:border-emerald-500'
                  }`}
                />
              </div>
            </div>

            <div>
              <label
                htmlFor="portal-reason"
                className="mb-1.5 block text-xs font-medium text-slate-400"
              >
                Grund / Beschreibung (optional)
              </label>
              <input
                id="portal-reason"
                type="text"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="z. B. Online-Banking oder Tracking-Link im Newsletter öffnen"
                className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
              />
            </div>

            {error && (
              <div
                role="alert"
                className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs text-rose-300"
              >
                {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
            >
              <Send className="h-4 w-4" />
              {submitting ? 'Wird gesendet…' : 'Ausnahme beim Admin anfragen'}
            </button>
          </form>
        </section>

        {/* Recent Requests for this Client */}
        <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
          <h2 className="mb-3 text-base font-semibold text-slate-100">Meine Anfragen</h2>
          {!me || me.recent_requests.length === 0 ? (
            <p className="py-4 text-sm text-slate-400">
              Noch keine Ausnahme-Anfragen von diesem Gerät gesendet.
            </p>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {me.recent_requests.map((req) => (
                <div
                  key={req.id}
                  className="flex flex-wrap items-center justify-between gap-3 py-3 text-sm"
                >
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-slate-100">
                        {req.duration_minutes} Minuten
                      </span>
                      {req.device_name && (
                        <span className="rounded bg-slate-800 px-2 py-0.5 text-xs text-slate-300">
                          {req.device_name}
                        </span>
                      )}
                      {req.client_mac && (
                        <span className="font-mono text-xs text-slate-400">{req.client_mac}</span>
                      )}
                    </div>
                    <p className="mt-0.5 text-xs text-slate-400">
                      {req.reason || 'Kein Grund angegeben'} •{' '}
                      {new Date(req.created_at).toLocaleString('de-DE')}
                    </p>
                    {req.admin_note && (
                      <p className="mt-1 text-xs text-sky-300">Admin-Notiz: {req.admin_note}</p>
                    )}
                  </div>
                  <RequestStatusBadge status={req.status} />
                </div>
              ))}
            </div>
          )}
        </section>
      </main>

      {toast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl border border-emerald-500/30 bg-slate-900 px-4 py-2.5 text-sm font-medium text-emerald-300 shadow-xl">
          {toast}
        </div>
      )}
    </div>
  );
}

function RequestStatusBadge({ status }: { status: 'pending' | 'approved' | 'rejected' }) {
  if (status === 'approved') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/15 px-3 py-1 text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30">
        <CheckCircle2 className="h-3.5 w-3.5" /> Genehmigt
      </span>
    );
  }
  if (status === 'rejected') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full bg-rose-500/15 px-3 py-1 text-xs font-medium text-rose-300 ring-1 ring-rose-500/30">
        <XCircle className="h-3.5 w-3.5" /> Abgelehnt
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full bg-amber-500/15 px-3 py-1 text-xs font-medium text-amber-300 ring-1 ring-amber-500/30">
      <Hourglass className="h-3.5 w-3.5" /> Ausstehend
    </span>
  );
}

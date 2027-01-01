import React, { useCallback, useEffect, useState } from 'react';
import { Wordmark } from './brand/Logo';
import StatusDot from './StatusDot';
import {
  badge,
  btnPrimary,
  btnSecondarySm,
  chip,
  errorBox,
  h2,
  input,
  label,
  lead,
  panel,
  panelHeader,
  warnBox,
} from './ui';
import { api, HttpError, PublicMeResponse } from '../api';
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

function describeRequestError(err: unknown): string {
  if (err instanceof HttpError && err.status === 429) {
    // Only the hourly limit sends Retry-After; the cap on open requests does not.
    if (err.retryAfter === null) {
      return 'Es sind bereits 3 offene Anfragen für deine IP vorhanden.';
    }
    const minutes = Math.max(1, Math.ceil(err.retryAfter / 60));
    return `Zu viele Anfragen in der letzten Stunde. Bitte in etwa ${minutes} ${
      minutes === 1 ? 'Minute' : 'Minuten'
    } erneut versuchen.`;
  }
  if (err instanceof HttpError && err.status === 400) {
    return 'Ungültige Eingabe (z. B. MAC-Format aa:bb:cc:dd:ee:ff prüfen).';
  }
  return 'Anfrage konnte nicht gesendet werden.';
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
      setError(describeRequestError(err));
    } finally {
      setSubmitting(false);
    }
  };

  const hasActiveBypass = Boolean(
    me?.active_bypass &&
    (!me.active_bypass.expires_at || new Date(me.active_bypass.expires_at).getTime() > nowMs)
  );

  return (
    <div className="min-h-screen bg-paper text-ink">
      <header className="border-b border-line bg-paper">
        <div className="mx-auto flex max-w-3xl items-center justify-between gap-4 px-4 py-3 sm:px-6">
          <div className="flex items-baseline gap-3">
            <h1 className="text-lg">
              <Wordmark />
            </h1>
            <span className="text-sm text-muted">Nutzer-Portal</span>
          </div>

          <button type="button" onClick={onOpenAdmin} className={btnSecondarySm}>
            Admin-Panel
          </button>
        </div>
      </header>

      <main className="mx-auto max-w-3xl space-y-5 px-4 py-6 sm:px-6">
        {loadError && (
          <div role="alert" className={warnBox}>
            {loadError}
            {me ? ' Angezeigt wird der zuletzt bekannte Stand.' : ''} Es wird automatisch erneut versucht.
          </div>
        )}

        {/* Device status */}
        <section className={panel} aria-labelledby="portal-device-heading">
          <div className={panelHeader}>
            <div>
              <h2 id="portal-device-heading" className={h2}>
                Dein Gerät im Netzwerk
              </h2>
              <p className={lead}>Automatisch über Netzwerkverbindung & ARP-Cache erkannt</p>
            </div>

            {me?.global_paused ? (
              <StatusDot tone="warn">Global pausiert</StatusDot>
            ) : hasActiveBypass && me?.active_bypass ? (
              <StatusDot tone="warn">
                Freigabe aktiv · Restzeit{' '}
                <span className="font-mono tabular-nums">
                  {formatRemaining(me.active_bypass.expires_at, nowMs)}
                </span>
              </StatusDot>
            ) : !me || loadError ? (
              <StatusDot tone="muted">
                {loadError ? 'Status unbekannt' : 'Status wird ermittelt…'}
              </StatusDot>
            ) : (
              <StatusDot tone="ok">Schutz aktiv</StatusDot>
            )}
          </div>

          <dl className="grid grid-cols-1 divide-y divide-line sm:grid-cols-2 sm:divide-x sm:divide-y-0">
            <div className="px-4 py-3">
              <dt className="text-sm text-muted">Erkannte IP-Adresse</dt>
              <dd className="mt-0.5 font-mono text-base tabular-nums text-ink">
                {me?.client_ip ?? 'Wird ermittelt…'}
              </dd>
            </div>
            <div className="px-4 py-3">
              <dt className="text-sm text-muted">Erkannte MAC-Adresse</dt>
              <dd className="mt-0.5">
                {me?.client_mac ? (
                  <span className="font-mono text-base tabular-nums text-ink">{me.client_mac}</span>
                ) : (
                  <span className="text-sm text-muted">
                    Nicht verfügbar (Localhost / geroutetes Netz)
                  </span>
                )}
              </dd>
            </div>
          </dl>

          {hasActiveBypass && me?.active_bypass && (
            <div className="border-t border-line px-4 py-3 text-sm text-ink">
              <strong className="font-semibold">Hinweis:</strong> Für dein Gerät ist aktuell eine
              Blocklist-Ausnahme aktiv
              {me.active_bypass.reason ? ` (${me.active_bypass.reason})` : ''}. DNS-Anfragen werden
              direkt aufgelöst.
            </div>
          )}
        </section>

        {/* Bypass request form */}
        <section className={panel} aria-labelledby="portal-request-heading">
          <div className="border-b border-line px-4 py-3">
            <h2 id="portal-request-heading" className={h2}>
              Temporäre Ausnahme anfragen
            </h2>
            <p className={lead}>
              Falls eine benötigte Seite oder App blockiert wird, kannst du beim Administrator eine
              zeitlich begrenzte Freigabe für deine IP- und MAC-Adresse anfordern.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4 px-4 py-4">
            <div>
              <label htmlFor="portal-duration" className={label}>
                Gewünschte Dauer (Minuten)
              </label>
              <div className="flex flex-wrap items-center gap-2">
                {PRESET_MINUTES.map((mins) => (
                  <button
                    key={mins}
                    type="button"
                    onClick={() => setDuration(mins)}
                    aria-pressed={duration === mins}
                    className={chip(duration === mins)}
                  >
                    <span className="font-mono tabular-nums">{mins}</span>{' '}
                  Min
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
                    className={`${input} h-[34px] w-24 py-0 font-mono tabular-nums`}
                  />
                  <span className="text-sm text-muted">Min (max. 1440)</span>
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="portal-device-name" className={label}>
                  Gerätename (optional)
                </label>
                <input
                  id="portal-device-name"
                  type="text"
                  value={deviceName}
                  onChange={(e) => setDeviceName(e.target.value)}
                  placeholder="z. B. Sebastians MacBook"
                  className={`${input} w-full`}
                />
              </div>

              <div>
                <label htmlFor="portal-mac" className={label}>
                  MAC-Adresse {me?.client_mac ? '(automatisch erkannt)' : '(optional)'}
                </label>
                <input
                  id="portal-mac"
                  type="text"
                  value={me?.client_mac ?? manualMac}
                  onChange={(e) => setManualMac(e.target.value)}
                  readOnly={Boolean(me?.client_mac)}
                  placeholder="aa:bb:cc:dd:ee:ff"
                  className={`${input} w-full font-mono ${
                    me?.client_mac ? 'cursor-not-allowed bg-paper text-muted' : ''
                  }`}
                />
              </div>
            </div>

            <div>
              <label htmlFor="portal-reason" className={label}>
                Grund / Beschreibung (optional)
              </label>
              <input
                id="portal-reason"
                type="text"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="z. B. Online-Banking oder Tracking-Link im Newsletter öffnen"
                className={`${input} w-full`}
              />
            </div>

            {error && (
              <div role="alert" className={errorBox}>
                {error}
              </div>
            )}

            <button type="submit" disabled={submitting} className={btnPrimary}>
              {submitting ? 'Wird gesendet…' : 'Ausnahme beim Admin anfragen'}
            </button>
          </form>
        </section>

        {/* Recent requests for this client */}
        <section className={panel} aria-labelledby="portal-history-heading">
          <h2 id="portal-history-heading" className={`${h2} border-b border-line px-4 py-3`}>
            Meine Anfragen
          </h2>
          {!me ? (
            <p className="px-4 py-4 text-sm text-muted">
              {loadError ? 'Anfragen konnten nicht geladen werden.' : 'Anfragen werden geladen…'}
            </p>
          ) : me.recent_requests.length === 0 ? (
            <p className="px-4 py-4 text-sm text-muted">
              Noch keine Ausnahme-Anfragen von diesem Gerät gesendet.
            </p>
          ) : (
            <ul className="divide-y divide-line">
              {me.recent_requests.map((req) => (
                <li
                  key={req.id}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium text-ink">
                        <span className="font-mono tabular-nums">{req.duration_minutes}</span>{' '}
                        Minuten
                      </span>
                      {req.device_name && <span className={badge()}>{req.device_name}</span>}
                      {req.client_mac && (
                        <span className="font-mono text-sm text-muted">{req.client_mac}</span>
                      )}
                    </div>
                    <p className="mt-0.5 text-sm text-muted">
                      {req.reason || 'Kein Grund angegeben'} ·{' '}
                      {new Date(req.created_at).toLocaleString('de-DE')}
                    </p>
                    {req.admin_note && (
                      <p className="mt-1 text-sm text-ink">Admin-Notiz: {req.admin_note}</p>
                    )}
                  </div>
                  <RequestStatusBadge status={req.status} />
                </li>
              ))}
            </ul>
          )}
        </section>
      </main>

      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 flex items-center gap-2 rounded-md border border-line bg-surface px-4 py-2.5 text-sm text-ink"
        >
          <span aria-hidden="true" className="inline-block h-2 w-2 rounded-full bg-ok" />
          {toast}
        </div>
      )}
    </div>
  );
}

function RequestStatusBadge({ status }: { status: 'pending' | 'approved' | 'rejected' }) {
  if (status === 'approved') return <StatusDot tone="ok">Genehmigt</StatusDot>;
  if (status === 'rejected') return <StatusDot tone="danger">Abgelehnt</StatusDot>;
  return <StatusDot tone="warn">Ausstehend</StatusDot>;
}

import React, { useState } from 'react';
import { api, HttpError, KnownClient } from '../../api';
import {
  INVALID_DURATION_MESSAGE,
  isValidBypassDuration,
  MAX_BYPASS_MINUTES,
} from './bypassDuration';
import type { AdminTabContext } from './types';
import { useBusyKeys } from './useBusyKeys';
import { btnPrimary, chip, h2, input, lead, panel } from '../ui';

interface DirectBypassFormProps extends AdminTabContext {
  knownClients: KnownClient[];
  /** Reload bypass data + stats after a bypass was created. */
  onCreated: () => Promise<unknown>;
}

export default function DirectBypassForm({
  knownClients,
  onCreated,
  showToast,
  reportError,
}: DirectBypassFormProps) {
  const [bypassIp, setBypassIp] = useState('');
  const [bypassMac, setBypassMac] = useState('');
  const [bypassDevice, setBypassDevice] = useState('');
  const [bypassReason, setBypassReason] = useState('');
  const [bypassMode, setBypassMode] = useState<'preset' | 'custom' | 'permanent'>('preset');
  const [bypassDuration, setBypassDuration] = useState<number>(30);
  const { isBusy, run } = useBusyKeys();
  const submitting = isBusy('create');

  const createBypass = async () => {
    if (!bypassIp.trim() && !bypassMac.trim()) {
      showToast('Bitte mindestens eine IP- oder MAC-Adresse angeben.', true);
      return;
    }
    if (bypassMode !== 'permanent' && !isValidBypassDuration(bypassDuration)) {
      showToast(INVALID_DURATION_MESSAGE, true);
      return;
    }
    try {
      await api.createAdminBypass({
        client_ip: bypassIp.trim() || undefined,
        client_mac: bypassMac.trim() || undefined,
        device_name: bypassDevice.trim() || undefined,
        reason: bypassReason.trim() || undefined,
        duration_minutes: bypassMode === 'permanent' ? null : bypassDuration,
      });
      setBypassIp('');
      setBypassMac('');
      setBypassDevice('');
      setBypassReason('');
      await onCreated();
      showToast('Client-Freigabe aktiviert');
    } catch (e) {
      const invalid = e instanceof HttpError && e.status === 400;
      reportError(
        e,
        invalid
          ? 'Ungültige IP-Adresse, MAC-Adresse oder Dauer'
          : 'Freigabe konnte nicht angelegt werden.'
      );
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void run('create', createBypass);
  };

  return (
    <section className={panel} aria-labelledby="direct-bypass-heading">
      <div className="border-b border-line px-4 py-3">
        <h2 id="direct-bypass-heading" className={h2}>
          Client direkt freischalten (Admin)
        </h2>
        <p className={lead}>
          Füge jederzeit ein Gerät per IP- und/oder MAC-Adresse für X Minuten oder unbefristet zur
          Ausnahme hinzu.
        </p>
      </div>

      <div className="space-y-4 px-4 py-4">
        {knownClients.length > 0 && (
          <div>
            <div className="mb-1.5 text-sm text-muted">
              Erkannte Netzwerkgeräte (Klick zum Ausfüllen)
            </div>
            <div className="flex flex-wrap gap-2">
              {knownClients.slice(0, 12).map((c) => (
                <button
                  key={c.client_ip}
                  type="button"
                  onClick={() => {
                    setBypassIp(c.client_ip);
                    setBypassMac(c.client_mac ?? '');
                  }}
                  className="inline-flex items-center gap-2 rounded-md border border-line bg-surface px-2.5 py-1 font-mono text-sm text-ink transition-colors hover:border-brand/60 hover:text-brand"
                >
                  {c.client_ip}
                  {c.client_mac && <span className="text-muted">{c.client_mac}</span>}
                </button>
              ))}
            </div>
          </div>
        )}

        <form onSubmit={handleSubmit} noValidate className="space-y-3">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <label htmlFor="bypass-ip" className="sr-only">
              IP-Adresse
            </label>
            <input
              id="bypass-ip"
              type="text"
              value={bypassIp}
              onChange={(e) => setBypassIp(e.target.value)}
              placeholder="IP-Adresse (z. B. 192.168.1.42)"
              className={`${input} font-mono placeholder:font-sans`}
            />
            <label htmlFor="bypass-mac" className="sr-only">
              MAC-Adresse
            </label>
            <input
              id="bypass-mac"
              type="text"
              value={bypassMac}
              onChange={(e) => setBypassMac(e.target.value)}
              placeholder="MAC-Adresse (aa:bb:cc:dd:ee:ff)"
              className={`${input} font-mono placeholder:font-sans`}
            />
            <label htmlFor="bypass-device" className="sr-only">
              Gerätename (optional)
            </label>
            <input
              id="bypass-device"
              type="text"
              value={bypassDevice}
              onChange={(e) => setBypassDevice(e.target.value)}
              placeholder="Gerätename (optional)"
              className={input}
            />
            <label htmlFor="bypass-reason" className="sr-only">
              Grund (optional)
            </label>
            <input
              id="bypass-reason"
              type="text"
              value={bypassReason}
              onChange={(e) => setBypassReason(e.target.value)}
              placeholder="Grund (optional)"
              className={input}
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {[5, 15, 30, 60].map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => {
                    setBypassMode('preset');
                    setBypassDuration(m);
                  }}
                  aria-pressed={bypassMode !== 'permanent' && bypassDuration === m}
                  className={chip(bypassMode !== 'permanent' && bypassDuration === m)}
                >
                  <span className="font-mono tabular-nums">{m}</span>{' '}
                  Min
                </button>
              ))}
              <div className="flex items-center gap-1.5">
                <label htmlFor="bypass-duration" className="sr-only">
                  Dauer in Minuten
                </label>
                <input
                  id="bypass-duration"
                  type="number"
                  min={1}
                  max={MAX_BYPASS_MINUTES}
                  value={bypassDuration}
                  onChange={(e) => {
                    setBypassMode('custom');
                    setBypassDuration(Number(e.target.value));
                  }}
                  className={`${input} h-[34px] w-24 py-0 font-mono tabular-nums`}
                />
                <span className="text-sm text-muted">Min</span>
              </div>
              <button
                type="button"
                onClick={() => setBypassMode('permanent')}
                aria-pressed={bypassMode === 'permanent'}
                className={chip(bypassMode === 'permanent')}
              >
                Unbefristet
              </button>
            </div>

            <button type="submit" disabled={submitting} className={btnPrimary}>
              {submitting ? 'Wird freigeschaltet…' : 'Client freischalten'}
            </button>
          </div>
        </form>
      </div>
    </section>
  );
}

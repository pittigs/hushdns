import React, { useState } from 'react';
import { Laptop, Plus } from 'lucide-react';
import { api, KnownClient } from '../../api';
import type { AdminTabContext } from './types';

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

  const handleCreateDirectBypass = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!bypassIp.trim() && !bypassMac.trim()) {
      showToast('Bitte mindestens eine IP- oder MAC-Adresse angeben.', true);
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
      reportError(e, 'Ungültige IP- oder MAC-Adresse');
    }
  };

  return (
    <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
      <h2 className="text-base font-semibold text-slate-100">Client direkt freischalten (Admin)</h2>
      <p className="mt-0.5 text-xs text-slate-400">
        Füge jederzeit ein Gerät per IP- und/oder MAC-Adresse für X Minuten oder unbefristet zur
        Ausnahme hinzu.
      </p>

      {knownClients.length > 0 && (
        <div className="mt-4">
          <div className="mb-2 text-xs font-medium uppercase tracking-wider text-slate-400">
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
                className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 transition hover:border-emerald-500/50 hover:bg-slate-800"
              >
                <Laptop className="h-3.5 w-3.5 text-sky-400" />
                <span className="font-mono">{c.client_ip}</span>
                {c.client_mac && (
                  <span className="font-mono text-emerald-300">({c.client_mac})</span>
                )}
              </button>
            ))}
          </div>
        </div>
      )}

      <form onSubmit={handleCreateDirectBypass} className="mt-4 space-y-4">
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
            className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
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
            className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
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
            className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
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
            className="rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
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
                className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                  bypassMode !== 'permanent' && bypassDuration === m
                    ? 'bg-emerald-500 text-slate-950'
                    : 'border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
                }`}
              >
                {m} Min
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
                max={525600}
                value={bypassDuration}
                onChange={(e) => {
                  setBypassMode('custom');
                  setBypassDuration(Number(e.target.value));
                }}
                className="w-20 rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-100 focus:border-emerald-500 focus:outline-none"
              />
              <span className="text-xs text-slate-400">Min</span>
            </div>
            <button
              type="button"
              onClick={() => setBypassMode('permanent')}
              aria-pressed={bypassMode === 'permanent'}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                bypassMode === 'permanent'
                  ? 'bg-sky-500 text-slate-950'
                  : 'border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800'
              }`}
            >
              Unbefristet
            </button>
          </div>

          <button
            type="submit"
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
          >
            <Plus className="h-4 w-4" /> Client freischalten
          </button>
        </div>
      </form>
    </section>
  );
}

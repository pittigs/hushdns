import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowDown,
  ArrowUp,
  Check,
  Loader2,
  Network,
  Plus,
  Save,
  Server,
  Trash2,
  Zap,
} from 'lucide-react';
import { api, LocalDnsRecord, UnauthorizedError, UpstreamTestResult } from '../api';

interface SettingsTabProps {
  onSaved: () => void | Promise<void>;
  onUnauthorized: () => void;
  showToast: (text: string, isError?: boolean) => void;
}

interface UpstreamPreset {
  label: string;
  url: string;
}

const UPSTREAM_PRESETS: UpstreamPreset[] = [
  { label: 'DNS.SB DoH', url: 'https://doh.dns.sb/dns-query' },
  { label: 'DNS.SB UDP', url: 'udp://185.222.222.222:53' },
  { label: 'AdGuard Unfiltered DoQ', url: 'quic://unfiltered.adguard-dns.com:853' },
  { label: 'Cloudflare DoH', url: 'https://cloudflare-dns.com/dns-query' },
  { label: 'Quad9 DoH', url: 'https://dns.quad9.net/dns-query' },
];

function extractErrorMessage(err: unknown, fallback: string): string {
  if (!(err instanceof Error) || !err.message) return fallback;
  try {
    const parsed: unknown = JSON.parse(err.message);
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'error' in parsed &&
      typeof (parsed as { error: unknown }).error === 'string'
    ) {
      return (parsed as { error: string }).error;
    }
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'message' in parsed &&
      typeof (parsed as { message: unknown }).message === 'string'
    ) {
      return (parsed as { message: string }).message;
    }
  } catch {
    // Plain text error body
  }
  return err.message;
}

function validateUpstreamUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Bitte eine Upstream-URL eingeben.';
  }
  const lower = trimmed.toLowerCase();
  const hasValidScheme =
    lower.startsWith('https://') ||
    lower.startsWith('quic://') ||
    lower.startsWith('udp://');
  if (!hasValidScheme) {
    return 'Upstream muss mit https://, quic:// oder udp:// beginnen.';
  }
  const afterScheme = trimmed.slice(trimmed.indexOf('://') + 3).trim();
  if (!afterScheme || /\s/.test(trimmed)) {
    return 'Bitte eine gültige Upstream-Adresse ohne Leerzeichen angeben.';
  }
  return null;
}

function getProtocolBadge(upstream: string): { label: string; badgeClass: string } {
  const lower = upstream.toLowerCase();
  if (lower.startsWith('https://')) {
    return {
      label: 'DoH',
      badgeClass: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
    };
  }
  if (lower.startsWith('quic://')) {
    return {
      label: 'DoQ',
      badgeClass: 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/30',
    };
  }
  if (lower.startsWith('udp://')) {
    return {
      label: 'UDP',
      badgeClass: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
    };
  }
  return {
    label: 'DNS',
    badgeClass: 'bg-slate-700/60 text-slate-300 ring-slate-600/50',
  };
}

function isValidIpv4(ip: string): boolean {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!match) return false;
  return match.slice(1).every((part) => {
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

function isLikelyIpv6(ip: string): boolean {
  return ip.includes(':') && /^[0-9a-fA-F:.]+$/.test(ip);
}

export default function SettingsTab({
  onSaved,
  onUnauthorized,
  showToast,
}: SettingsTabProps) {
  // Upstream state
  const [upstreams, setUpstreams] = useState<string[]>([]);
  const [savedUpstreams, setSavedUpstreams] = useState<string[]>([]);
  const [loadingUpstreams, setLoadingUpstreams] = useState(true);
  const [savingUpstreams, setSavingUpstreams] = useState(false);
  const [customUpstream, setCustomUpstream] = useState('');
  const [upstreamError, setUpstreamError] = useState<string | null>(null);
  const [testingMap, setTestingMap] = useState<Record<string, boolean>>({});
  const [testResults, setTestResults] = useState<Record<string, UpstreamTestResult>>({});

  // Local DNS state
  const [localRecords, setLocalRecords] = useState<LocalDnsRecord[]>([]);
  const [loadingLocalDns, setLoadingLocalDns] = useState(true);
  const [localDomain, setLocalDomain] = useState('');
  const [localType, setLocalType] = useState<'A' | 'AAAA'>('A');
  const [localValue, setLocalValue] = useState('');
  const [localTtl, setLocalTtl] = useState('300');
  const [localDnsError, setLocalDnsError] = useState<string | null>(null);
  const [addingLocalDns, setAddingLocalDns] = useState(false);
  const [deletingLocalId, setDeletingLocalId] = useState<number | null>(null);

  const loadSettings = useCallback(async () => {
    setLoadingUpstreams(true);
    setLoadingLocalDns(true);
    try {
      const [upstreamRes, localRes] = await Promise.all([
        api.getUpstreams(),
        api.getLocalDns(),
      ]);
      setUpstreams(upstreamRes.upstreams);
      setSavedUpstreams(upstreamRes.upstreams);
      setLocalRecords(localRes);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      showToast(extractErrorMessage(err, 'Einstellungen konnten nicht geladen werden.'), true);
    } finally {
      setLoadingUpstreams(false);
      setLoadingLocalDns(false);
    }
  }, [onUnauthorized, showToast]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const hasUnsavedChanges =
    upstreams.length !== savedUpstreams.length ||
    upstreams.some((u, idx) => u !== savedUpstreams[idx]);

  const handleMoveUpstream = (index: number, direction: -1 | 1) => {
    const target = index + direction;
    if (target < 0 || target >= upstreams.length) return;
    setUpstreamError(null);
    setUpstreams((prev) => {
      const next = [...prev];
      const [moved] = next.splice(index, 1);
      next.splice(target, 0, moved);
      return next;
    });
  };

  const handleRemoveUpstream = (index: number) => {
    if (upstreams.length <= 1) {
      setUpstreamError('Mindestens ein Upstream-DNS-Server muss konfiguriert bleiben.');
      return;
    }
    setUpstreamError(null);
    setUpstreams((prev) => prev.filter((_, idx) => idx !== index));
  };

  const addUpstreamEntry = (rawUrl: string) => {
    const trimmed = rawUrl.trim();
    const validationError = validateUpstreamUrl(trimmed);
    if (validationError) {
      setUpstreamError(validationError);
      return false;
    }
    if (upstreams.includes(trimmed)) {
      setUpstreamError('Dieser Upstream-Server ist bereits in der Liste.');
      return false;
    }
    setUpstreamError(null);
    setUpstreams((prev) => [...prev, trimmed]);
    return true;
  };

  const handleAddCustomUpstream = (e: React.FormEvent) => {
    e.preventDefault();
    if (addUpstreamEntry(customUpstream)) {
      setCustomUpstream('');
    }
  };

  const handleTestUpstream = async (upstream: string) => {
    setTestingMap((prev) => ({ ...prev, [upstream]: true }));
    try {
      const result = await api.testUpstream(upstream);
      setTestResults((prev) => ({ ...prev, [upstream]: result }));
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      setTestResults((prev) => ({
        ...prev,
        [upstream]: {
          ok: false,
          upstream,
          latency_ms: 0,
          answers: [],
          error: extractErrorMessage(err, 'Verbindungstest fehlgeschlagen'),
        },
      }));
    } finally {
      setTestingMap((prev) => ({ ...prev, [upstream]: false }));
    }
  };

  const handleSaveUpstreams = async () => {
    if (upstreams.length === 0) {
      setUpstreamError('Mindestens ein Upstream-DNS-Server muss konfiguriert sein.');
      return;
    }
    setUpstreamError(null);
    setSavingUpstreams(true);
    try {
      const res = await api.saveUpstreams(upstreams);
      setUpstreams(res.upstreams);
      setSavedUpstreams(res.upstreams);
      await onSaved();
      showToast('Upstream-DNS-Server gespeichert & aktiviert');
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      const msg = extractErrorMessage(err, 'Upstream-Server konnten nicht gespeichert werden.');
      setUpstreamError(msg);
      showToast(msg, true);
    } finally {
      setSavingUpstreams(false);
    }
  };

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
      const msg = extractErrorMessage(err, 'Lokaler DNS-Eintrag konnte nicht gespeichert werden.');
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
      showToast(extractErrorMessage(err, 'Eintrag konnte nicht gelöscht werden.'), true);
    } finally {
      setDeletingLocalId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Section 1: Upstream-DNS-Server */}
      <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-sky-500/15 text-sky-400 ring-1 ring-sky-500/30">
              <Server className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Upstream-DNS-Server (DoH / DoQ / UDP)
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Reihenfolge bestimmt die Priorität (#1 = Primär, weitere dienen als Fallback).
                Unterstützt <code className="text-slate-300">https://</code>,{' '}
                <code className="text-slate-300">quic://</code> und{' '}
                <code className="text-slate-300">udp://</code>.
              </p>
            </div>
          </div>

          {hasUnsavedChanges && (
            <span className="rounded-full bg-amber-500/15 px-3 py-1 text-xs font-medium text-amber-300 ring-1 ring-amber-500/30">
              Ungespeicherte Änderungen
            </span>
          )}
        </div>

        {/* Upstream List */}
        <div className="mt-5 space-y-2.5">
          {loadingUpstreams ? (
            <div className="flex items-center gap-2 rounded-xl border border-slate-800 bg-slate-950/60 px-4 py-5 text-sm text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin text-emerald-400" />
              Lade Upstream-Konfiguration…
            </div>
          ) : upstreams.length === 0 ? (
            <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-4 text-sm text-rose-300">
              Keine Upstream-Server konfiguriert. Bitte füge mindestens einen Server hinzu.
            </div>
          ) : (
            upstreams.map((upstream, idx) => {
              const proto = getProtocolBadge(upstream);
              const isTesting = Boolean(testingMap[upstream]);
              const testResult = testResults[upstream];
              const isLastRemaining = upstreams.length <= 1;

              return (
                <div
                  key={`${upstream}-${idx}`}
                  className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center rounded-md px-2 py-0.5 font-mono text-xs font-semibold ${
                          idx === 0
                            ? 'bg-emerald-500/15 text-emerald-300 ring-1 ring-emerald-500/30'
                            : 'bg-slate-800 text-slate-400'
                        }`}
                      >
                        #{idx + 1}
                      </span>
                      <span
                        className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-semibold ring-1 ${proto.badgeClass}`}
                      >
                        {proto.label}
                      </span>
                      <span className="min-w-0 break-all font-mono text-xs text-slate-100 sm:text-sm">
                        {upstream}
                      </span>
                    </div>

                    {testResult && (
                      <div className="flex flex-wrap items-center gap-2 pl-0.5">
                        {testResult.ok ? (
                          <>
                            <span className="inline-flex items-center rounded-full bg-emerald-500/15 px-2.5 py-0.5 font-mono text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30">
                              {testResult.latency_ms.toFixed(1)} ms ✓
                            </span>
                            {testResult.answers.length > 0 && (
                              <span className="font-mono text-xs text-slate-400">
                                {testResult.answers.join(', ')}
                              </span>
                            )}
                          </>
                        ) : (
                          <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2.5 py-0.5 text-xs font-medium text-rose-300 ring-1 ring-rose-500/30">
                            <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                            {testResult.error || 'Verbindungstest fehlgeschlagen'}
                          </span>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleMoveUpstream(idx, -1)}
                      disabled={idx === 0}
                      title="Priorität erhöhen"
                      aria-label={`${upstream} nach oben verschieben`}
                      className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-700 bg-slate-900 text-slate-300 transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-35"
                    >
                      <ArrowUp className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleMoveUpstream(idx, 1)}
                      disabled={idx === upstreams.length - 1}
                      title="Priorität verringern"
                      aria-label={`${upstream} nach unten verschieben`}
                      className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-700 bg-slate-900 text-slate-300 transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-35"
                    >
                      <ArrowDown className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleTestUpstream(upstream)}
                      disabled={isTesting}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 text-xs font-medium text-sky-300 transition hover:bg-sky-500/20 disabled:opacity-50"
                    >
                      {isTesting ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Zap className="h-3.5 w-3.5" />
                      )}
                      {isTesting ? 'Teste…' : 'Testen'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleRemoveUpstream(idx)}
                      disabled={isLastRemaining}
                      title={
                        isLastRemaining
                          ? 'Mindestens ein Upstream-Server muss verbleiben'
                          : 'Upstream entfernen'
                      }
                      aria-label={`${upstream} entfernen`}
                      className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-slate-800 bg-slate-900 text-slate-400 transition hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300 disabled:cursor-not-allowed disabled:opacity-35"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>

        {/* Add Custom Upstream */}
        <form onSubmit={handleAddCustomUpstream} className="mt-4 space-y-3">
          <div className="flex flex-col gap-2.5 sm:flex-row">
            <input
              type="text"
              value={customUpstream}
              onChange={(e) => {
                setCustomUpstream(e.target.value);
                if (upstreamError) setUpstreamError(null);
              }}
              placeholder="Benutzerdefinierter Upstream (https://…, quic://… oder udp://…)"
              aria-label="Benutzerdefinierter Upstream-Server"
              className="min-w-0 flex-1 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2 font-mono text-sm text-slate-100 placeholder:font-sans placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
            />
            <button
              type="submit"
              className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-medium text-slate-100 transition hover:bg-slate-700"
            >
              <Plus className="h-4 w-4 text-emerald-400" />
              Hinzufügen
            </button>
          </div>

          {upstreamError && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{upstreamError}</span>
            </div>
          )}
        </form>

        {/* Presets */}
        <div className="mt-4">
          <div className="mb-2 text-xs font-medium uppercase tracking-wider text-slate-400">
            Schnellauswahl-Presets
          </div>
          <div className="flex flex-wrap gap-2">
            {UPSTREAM_PRESETS.map((preset) => {
              const alreadyAdded = upstreams.includes(preset.url);
              return (
                <button
                  key={preset.url}
                  type="button"
                  onClick={() => addUpstreamEntry(preset.url)}
                  disabled={alreadyAdded}
                  title={preset.url}
                  className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
                    alreadyAdded
                      ? 'cursor-default border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                      : 'border-slate-700 bg-slate-950 text-slate-300 hover:border-emerald-500/50 hover:bg-slate-800 hover:text-slate-100'
                  }`}
                >
                  {alreadyAdded ? (
                    <Check className="h-3.5 w-3.5 text-emerald-400" />
                  ) : (
                    <Plus className="h-3.5 w-3.5 text-slate-400" />
                  )}
                  {preset.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Save Bar */}
        <div className="mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-slate-800/80 pt-4">
          <p className="text-xs text-slate-400">
            Änderungen werden live für den DNS-Resolver übernommen und dauerhaft gespeichert.
          </p>
          <button
            type="button"
            onClick={() => void handleSaveUpstreams()}
            disabled={savingUpstreams || loadingUpstreams || upstreams.length === 0}
            className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {savingUpstreams ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Save className="h-4 w-4" />
            )}
            {savingUpstreams ? 'Speichere…' : 'Änderungen speichern & aktivieren'}
          </button>
        </div>
      </section>

      {/* Section 2: Lokale DNS-Einträge */}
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
                <label className="mb-1 block text-xs font-medium text-slate-400">Domain</label>
                <input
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
                <label className="mb-1 block text-xs font-medium text-slate-400">Typ</label>
                <select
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
                <label className="mb-1 block text-xs font-medium text-slate-400">IP-Adresse</label>
                <input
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
                <label className="mb-1 block text-xs font-medium text-slate-400">TTL</label>
                <input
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
                  <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                    Noch keine lokalen DNS-Einträge konfiguriert.
                  </td>
                </tr>
              ) : (
                localRecords.map((record) => (
                  <tr key={record.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-mono text-xs text-slate-100">
                      {record.domain}
                    </td>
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
                    <td className="px-4 py-3 font-mono text-xs text-emerald-300">
                      {record.value}
                    </td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-300">
                      {record.ttl} s
                    </td>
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
    </div>
  );
}

import React, { useState } from 'react';
import { ArrowDown, ArrowUp, Check, Loader2, Plus, Trash2 } from 'lucide-react';
import { api, UnauthorizedError, UpstreamTestResult } from '../../api';
import type { ShowToast } from '../admin/useToast';
import { getProtocolBadge, UPSTREAM_PRESETS, validateUpstreamUrl } from './settingsUtils';
import { describeApiError } from '../../errors';
import { formatMs } from '../../format';
import StatusDot from '../StatusDot';
import {
  btnIcon,
  btnIconDanger,
  btnPrimary,
  btnSecondary,
  btnSecondarySm,
  errorBox,
  h2,
  input,
  lead,
  panel,
  panelHeader,
} from '../ui';

interface UpstreamSectionProps {
  upstreams: string[];
  onUpstreamsChange: (upstreams: string[]) => void;
  hasUnsavedChanges: boolean;
  /** Called with the list the server stored. */
  onUpstreamsSaved: (upstreams: string[]) => void;
  customUpstream: string;
  onCustomUpstreamChange: (value: string) => void;
  loadingUpstreams: boolean;
  onSaved: () => void | Promise<void>;
  onUnauthorized: () => void;
  showToast: ShowToast;
}

export default function UpstreamSection({
  upstreams,
  onUpstreamsChange,
  hasUnsavedChanges,
  onUpstreamsSaved,
  customUpstream,
  onCustomUpstreamChange,
  loadingUpstreams,
  onSaved,
  onUnauthorized,
  showToast,
}: UpstreamSectionProps) {
  const [savingUpstreams, setSavingUpstreams] = useState(false);
  const [upstreamError, setUpstreamError] = useState<string | null>(null);
  const [testingMap, setTestingMap] = useState<Record<string, boolean>>({});
  const [testResults, setTestResults] = useState<Record<string, UpstreamTestResult>>({});

  const handleMoveUpstream = (index: number, direction: -1 | 1) => {
    const target = index + direction;
    if (target < 0 || target >= upstreams.length) return;
    setUpstreamError(null);
    const next = [...upstreams];
    const [moved] = next.splice(index, 1);
    next.splice(target, 0, moved);
    onUpstreamsChange(next);
  };

  const handleRemoveUpstream = (index: number) => {
    if (upstreams.length <= 1) {
      setUpstreamError('Mindestens ein Upstream-DNS-Server muss konfiguriert bleiben.');
      return;
    }
    setUpstreamError(null);
    onUpstreamsChange(upstreams.filter((_, idx) => idx !== index));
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
    onUpstreamsChange([...upstreams, trimmed]);
    return true;
  };

  const handleAddCustomUpstream = (e: React.FormEvent) => {
    e.preventDefault();
    if (addUpstreamEntry(customUpstream)) {
      onCustomUpstreamChange('');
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
          error: describeApiError(err, 'Verbindungstest fehlgeschlagen'),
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
      onUpstreamsSaved(res.upstreams);
      await onSaved();
      showToast('Upstream-DNS-Server gespeichert & aktiviert');
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      const msg = describeApiError(err, 'Upstream-Server konnten nicht gespeichert werden.');
      setUpstreamError(msg);
      showToast(msg, true);
    } finally {
      setSavingUpstreams(false);
    }
  };

  return (
    <section className={panel} aria-labelledby="upstream-heading">
      <div className={panelHeader}>
        <div>
          <h2 id="upstream-heading" className={h2}>
            Upstream-DNS-Server (DoH / DoQ / UDP)
          </h2>
          <p className={lead}>
            Reihenfolge bestimmt die Priorität (#1 = Primär, weitere dienen als Fallback).
            Unterstützt <code className="font-mono text-ink">https://</code>,{' '}
            <code className="font-mono text-ink">quic://</code>,{' '}
            <code className="font-mono text-ink">doq://</code> und{' '}
            <code className="font-mono text-ink">udp://</code>.
          </p>
        </div>

        {hasUnsavedChanges && <StatusDot tone="warn">Ungespeicherte Änderungen</StatusDot>}
      </div>

      {/* Upstream list */}
      {loadingUpstreams ? (
        <div role="status" className="flex items-center gap-2 px-4 py-4 text-sm text-muted">
          <Loader2 className="h-4 w-4 animate-spin text-brand" aria-hidden="true" />
          Lade Upstream-Konfiguration…
        </div>
      ) : upstreams.length === 0 ? (
        <div className="px-4 py-4 text-sm text-danger">
          Keine Upstream-Server konfiguriert. Bitte füge mindestens einen Server hinzu.
        </div>
      ) : (
        <ol className="divide-y divide-line">
          {upstreams.map((upstream, idx) => {
            const proto = getProtocolBadge(upstream);
            const isTesting = Boolean(testingMap[upstream]);
            const testResult = testResults[upstream];
            const isLastRemaining = upstreams.length <= 1;

            return (
              <li
                key={`${upstream}-${idx}`}
                className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                    <span
                      className={`w-6 shrink-0 text-right font-mono text-sm tabular-nums ${
                        idx === 0 ? 'font-medium text-brand' : 'text-muted'
                      }`}
                    >
                      #{idx + 1}
                    </span>
                    <span
                      className={`inline-flex w-10 shrink-0 font-mono text-xs font-medium ${proto.badgeClass}`}
                    >
                      {proto.label}
                    </span>
                    <span className="min-w-0 break-all font-mono text-sm text-ink">
                      {upstream}
                    </span>
                  </div>

                  {testResult && (
                    <div className="flex flex-wrap items-center gap-2 pl-[5.25rem] text-sm">
                      {testResult.ok ? (
                        <>
                          <StatusDot tone="ok">
                            <span className="font-mono tabular-nums">
                              {formatMs(testResult.latency_ms, 1)}
                            </span>
                          </StatusDot>
                          {testResult.answers.length > 0 && (
                            <span className="font-mono text-muted">
                              {testResult.answers.join(', ')}
                            </span>
                          )}
                        </>
                      ) : (
                        <StatusDot tone="danger" className="text-danger">
                          {testResult.error || 'Verbindungstest fehlgeschlagen'}
                        </StatusDot>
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
                    className={btnIcon}
                  >
                    <ArrowUp className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    onClick={() => handleMoveUpstream(idx, 1)}
                    disabled={idx === upstreams.length - 1}
                    title="Priorität verringern"
                    aria-label={`${upstream} nach unten verschieben`}
                    className={btnIcon}
                  >
                    <ArrowDown className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleTestUpstream(upstream)}
                    disabled={isTesting}
                    className={`${btnSecondarySm} h-8`}
                  >
                    {isTesting && (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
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
                    className={btnIconDanger}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  </button>
                </div>
              </li>
            );
          })}
        </ol>
      )}

      <div className="space-y-4 border-t border-line px-4 py-4">
        {/* Add custom upstream (not before the saved list is known, it would be replaced) */}
        <form onSubmit={handleAddCustomUpstream} className="space-y-3">
          <div className="flex flex-col gap-2.5 sm:flex-row">
            <input
              type="text"
              value={customUpstream}
              onChange={(e) => {
                onCustomUpstreamChange(e.target.value);
                if (upstreamError) setUpstreamError(null);
              }}
              placeholder="Benutzerdefinierter Upstream (https://…, quic://…, doq://… oder udp://…)"
              aria-label="Benutzerdefinierter Upstream-Server"
              className={`${input} min-w-0 flex-1 font-mono placeholder:font-sans`}
            />
            <button
              type="submit"
              disabled={loadingUpstreams}
              className={`${btnSecondary} shrink-0`}
            >
              Hinzufügen
            </button>
          </div>

          {upstreamError && (
            <div role="alert" className={errorBox}>
              <span>{upstreamError}</span>
            </div>
          )}
        </form>

        {/* Presets */}
        <div>
          <div className="mb-1.5 text-sm text-muted">Schnellauswahl-Presets</div>
          <div className="flex flex-wrap gap-2">
            {UPSTREAM_PRESETS.map((preset) => {
              const alreadyAdded = upstreams.includes(preset.url);
              return (
                <button
                  key={preset.url}
                  type="button"
                  onClick={() => addUpstreamEntry(preset.url)}
                  disabled={alreadyAdded || loadingUpstreams}
                  title={preset.url}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-sm transition-colors ${
                    alreadyAdded
                      ? 'cursor-default border-line bg-paper text-muted'
                      : 'border-line bg-surface text-ink hover:border-brand/60 hover:text-brand'
                  }`}
                >
                  {alreadyAdded ? (
                    <Check className="h-3.5 w-3.5 text-ok" aria-hidden="true" />
                  ) : (
                    <Plus className="h-3.5 w-3.5 text-muted" aria-hidden="true" />
                  )}
                  {preset.label}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Save bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line px-4 py-3">
        <p className="text-sm text-muted">
          Änderungen werden live für den DNS-Resolver übernommen und dauerhaft gespeichert.
        </p>
        <button
          type="button"
          onClick={() => void handleSaveUpstreams()}
          disabled={savingUpstreams || loadingUpstreams || upstreams.length === 0}
          className={btnPrimary}
        >
          {savingUpstreams && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
          {savingUpstreams ? 'Speichere…' : 'Änderungen speichern & aktivieren'}
        </button>
      </div>
    </section>
  );
}

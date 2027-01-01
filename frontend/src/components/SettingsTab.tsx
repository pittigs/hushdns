import React, { useCallback, useEffect, useState } from 'react';
import { api, LocalDnsRecord, UnauthorizedError } from '../api';
import type { ShowToast } from './admin/useToast';
import LocalDnsSection from './settings/LocalDnsSection';
import PasswordSection from './settings/PasswordSection';
import { describeApiError } from '../errors';
import { ErrorBanner } from './admin/LoadState';
import UpstreamSection from './settings/UpstreamSection';

/** Unsaved upstream edits. Kept by the admin panel so they survive a tab change. */
export interface UpstreamDraft {
  /** Edited list, or null while it equals the saved one. */
  upstreams: string[] | null;
  /** Text in the "custom upstream" field. */
  custom: string;
}

export const EMPTY_UPSTREAM_DRAFT: UpstreamDraft = { upstreams: null, custom: '' };

interface SettingsTabProps {
  upstreamDraft: UpstreamDraft;
  setUpstreamDraft: React.Dispatch<React.SetStateAction<UpstreamDraft>>;
  onSaved: () => void | Promise<void>;
  onUnauthorized: () => void;
  showToast: ShowToast;
}

export default function SettingsTab({
  upstreamDraft,
  setUpstreamDraft,
  onSaved,
  onUnauthorized,
  showToast,
}: SettingsTabProps) {
  const [savedUpstreams, setSavedUpstreams] = useState<string[]>([]);
  const [loadingUpstreams, setLoadingUpstreams] = useState(true);
  const [localRecords, setLocalRecords] = useState<LocalDnsRecord[]>([]);
  const [loadingLocalDns, setLoadingLocalDns] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const loadSettings = useCallback(async () => {
    setLoadingUpstreams(true);
    setLoadingLocalDns(true);
    setLoadError(null);
    try {
      const [upstreamRes, localRes] = await Promise.all([api.getUpstreams(), api.getLocalDns()]);
      setSavedUpstreams(upstreamRes.upstreams);
      setLocalRecords(localRes);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      setLoadError(describeApiError(err, 'Einstellungen konnten nicht geladen werden.'));
    } finally {
      setLoadingUpstreams(false);
      setLoadingLocalDns(false);
    }
  }, [onUnauthorized]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleUpstreamsChange = (next: string[]) => {
    const unchanged =
      next.length === savedUpstreams.length && next.every((u, idx) => u === savedUpstreams[idx]);
    setUpstreamDraft((prev) => ({ ...prev, upstreams: unchanged ? null : next }));
  };

  const handleUpstreamsSaved = (saved: string[]) => {
    setSavedUpstreams(saved);
    setUpstreamDraft((prev) => ({ ...prev, upstreams: null }));
  };

  return (
    <div className="space-y-5">
      {loadError ? (
        <ErrorBanner message={loadError} onRetry={() => void loadSettings()} />
      ) : (
        <>
          {/* Section 1: Upstream-DNS-Server */}
          <UpstreamSection
            upstreams={upstreamDraft.upstreams ?? savedUpstreams}
            onUpstreamsChange={handleUpstreamsChange}
            hasUnsavedChanges={upstreamDraft.upstreams !== null}
            onUpstreamsSaved={handleUpstreamsSaved}
            customUpstream={upstreamDraft.custom}
            onCustomUpstreamChange={(custom) => setUpstreamDraft((prev) => ({ ...prev, custom }))}
            loadingUpstreams={loadingUpstreams}
            onSaved={onSaved}
            onUnauthorized={onUnauthorized}
            showToast={showToast}
          />

          {/* Section 2: Lokale DNS-Einträge */}
          <LocalDnsSection
            localRecords={localRecords}
            setLocalRecords={setLocalRecords}
            loadingLocalDns={loadingLocalDns}
            onUnauthorized={onUnauthorized}
            showToast={showToast}
          />
        </>
      )}

      {/* Section 3: Admin-Passwort */}
      <PasswordSection onUnauthorized={onUnauthorized} />
    </div>
  );
}

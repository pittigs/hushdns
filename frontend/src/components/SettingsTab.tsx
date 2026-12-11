import React, { useCallback, useEffect, useState } from 'react';
import { api, LocalDnsRecord, UnauthorizedError } from '../api';
import type { ShowToast } from './admin/useToast';
import LocalDnsSection from './settings/LocalDnsSection';
import PasswordSection from './settings/PasswordSection';
import { describeApiError } from '../errors';
import { ErrorBanner } from './admin/LoadState';
import UpstreamSection from './settings/UpstreamSection';

interface SettingsTabProps {
  onSaved: () => void | Promise<void>;
  onUnauthorized: () => void;
  showToast: ShowToast;
}

export default function SettingsTab({ onSaved, onUnauthorized, showToast }: SettingsTabProps) {
  const [upstreams, setUpstreams] = useState<string[]>([]);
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
      setUpstreams(upstreamRes.upstreams);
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

  return (
    <div className="space-y-5">
      {loadError ? (
        <ErrorBanner message={loadError} onRetry={() => void loadSettings()} />
      ) : (
        <>
          {/* Section 1: Upstream-DNS-Server */}
          <UpstreamSection
            upstreams={upstreams}
            setUpstreams={setUpstreams}
            savedUpstreams={savedUpstreams}
            setSavedUpstreams={setSavedUpstreams}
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

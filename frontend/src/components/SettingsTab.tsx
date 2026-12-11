import React, { useCallback, useEffect, useState } from 'react';
import { api, LocalDnsRecord, UnauthorizedError } from '../api';
import type { ShowToast } from './admin/useToast';
import LocalDnsSection from './settings/LocalDnsSection';
import PasswordSection from './settings/PasswordSection';
import { extractErrorMessage } from './settings/settingsUtils';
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

  const loadSettings = useCallback(async () => {
    setLoadingUpstreams(true);
    setLoadingLocalDns(true);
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
      showToast(extractErrorMessage(err, 'Einstellungen konnten nicht geladen werden.'), true);
    } finally {
      setLoadingUpstreams(false);
      setLoadingLocalDns(false);
    }
  }, [onUnauthorized, showToast]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  return (
    <div className="space-y-6">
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

      {/* Section 3: Admin-Passwort */}
      <PasswordSection onUnauthorized={onUnauthorized} />
    </div>
  );
}

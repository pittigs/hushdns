import React, { useState } from 'react';
import { ArrowLeft } from 'lucide-react';
import { api, HttpError, UnauthorizedError } from '../api';
import { describeApiError } from '../errors';
import { Wordmark } from './brand/Logo';
import { btnPrimary, errorBox, input, label, panel } from './ui';

interface AdminAuthViewProps {
  configured: boolean;
  onAuthenticated: () => void;
  onBackToPortal: () => void;
}

export default function AdminAuthView({
  configured,
  onAuthenticated,
  onBackToPortal,
}: AdminAuthViewProps) {
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [setupToken, setSetupToken] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!configured) {
      if (!setupToken.trim()) {
        setError('Bitte den Einrichtungs-Token aus dem Server-Log eingeben.');
        return;
      }
      if (password.length < 6) {
        setError('Das Admin-Passwort muss mindestens 6 Zeichen lang sein.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Die beiden Passwörter stimmen nicht überein.');
        return;
      }
    }

    setLoading(true);
    try {
      if (configured) {
        await api.loginAdmin(password);
      } else {
        await api.setupAdmin(password, setupToken);
      }
      onAuthenticated();
    } catch (err) {
      const status = err instanceof HttpError ? err.status : undefined;
      if (status === 429) {
        setError('Zu viele Fehlversuche. Bitte in 15 Minuten erneut versuchen.');
      } else if (configured) {
        setError(
          err instanceof UnauthorizedError || status === 403
            ? 'Falsches Admin-Passwort. Bitte erneut versuchen.'
            : describeApiError(err, 'Anmeldung fehlgeschlagen.')
        );
      } else if (status === 403) {
        setError('Ungültiger Einrichtungs-Token. Bitte den Token aus dem Server-Log prüfen.');
      } else if (status === 409) {
        setError('Das Admin-Passwort wurde bereits eingerichtet. Bitte neu laden und anmelden.');
      } else {
        setError(describeApiError(err, 'Passwort konnte nicht eingerichtet werden.'));
      }
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-paper px-4 py-10 text-ink">
      <div className="w-full max-w-sm">
        <div className="mb-6 text-xl">
          <Wordmark markSize={26} />
        </div>

        <div className={`${panel} p-5`}>
          <h1 className="text-lg font-semibold">
            {configured ? 'Admin-Anmeldung' : 'Admin-Passwort einrichten'}
          </h1>
          <p className="mt-1 text-sm text-muted">
            {configured
              ? 'Bitte melde dich an, um DNS-Regeln, Blocklisten und Freigaben zu verwalten.'
              : 'Erster Start: Gib den Einrichtungs-Token aus dem Server-Log ein und lege ein Passwort fest (min. 6 Zeichen).'}
          </p>

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {!configured && (
              <div>
                <label htmlFor="setup-token" className={label}>
                  Einrichtungs-Token
                </label>
                <input
                  id="setup-token"
                  type="text"
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  autoFocus
                  required
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Token aus dem Server-Log…"
                  className={`${input} w-full font-mono`}
                />
                <p className="mt-1.5 text-sm text-muted">
                  Steht beim Start im Log, z. B. <code className="font-mono">journalctl -u hushdns</code>{' '}
                  oder <code className="font-mono">docker logs hushdns</code>.
                </p>
              </div>
            )}
            <div>
              <label htmlFor="admin-password" className={label}>
                Admin-Passwort
              </label>
              <input
                id="admin-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoFocus={configured}
                required
                placeholder="Passwort eingeben…"
                className={`${input} w-full`}
              />
            </div>

            {!configured && (
              <div>
                <label htmlFor="admin-password-confirm" className={label}>
                  Passwort bestätigen
                </label>
                <input
                  id="admin-password-confirm"
                  type="password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                  placeholder="Passwort wiederholen…"
                  className={`${input} w-full`}
                />
              </div>
            )}

            {error && (
              <div role="alert" className={errorBox}>
                {error}
              </div>
            )}

            <button type="submit" disabled={loading} className={`${btnPrimary} w-full`}>
              {loading ? 'Bitte warten…' : configured ? 'Anmelden' : 'Passwort speichern & öffnen'}
            </button>
          </form>
        </div>

        <button
          type="button"
          onClick={onBackToPortal}
          className="mt-4 inline-flex items-center gap-1.5 text-sm text-muted hover:text-brand"
        >
          <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
          Zurück zum Nutzer-Portal
        </button>
      </div>
    </div>
  );
}

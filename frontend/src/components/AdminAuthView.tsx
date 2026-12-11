import React, { useState } from 'react';
import { Shield, Lock, ArrowLeft, KeyRound } from 'lucide-react';
import { api, HttpError, UnauthorizedError } from '../api';
import { describeApiError } from '../errors';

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
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-950 px-4 text-slate-100">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/70 p-6 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-emerald-500/15 text-emerald-400 ring-1 ring-emerald-500/30">
            {configured ? <Lock className="h-5 w-5" /> : <KeyRound className="h-5 w-5" />}
          </div>
          <div>
            <h1 className="text-lg font-semibold">
              {configured ? 'Admin-Anmeldung' : 'Admin-Passwort einrichten'}
            </h1>
            <p className="text-xs text-slate-400">
              {configured
                ? 'Bitte melde dich an, um DNS-Regeln, Blocklisten und Freigaben zu verwalten.'
                : 'Erster Start: Gib den Einrichtungs-Token aus dem Server-Log ein und lege ein Passwort fest (min. 6 Zeichen).'}
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          {!configured && (
            <div>
              <label
                htmlFor="setup-token"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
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
                className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3.5 py-2.5 font-mono text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
              />
              <p className="mt-1.5 text-xs text-slate-400">
                Steht beim Start im Log, z. B. <code>journalctl -u dns-blocker</code> oder{' '}
                <code>docker logs dns-blocker</code>.
              </p>
            </div>
          )}
          <div>
            <label
              htmlFor="admin-password"
              className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400"
            >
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
              className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          {!configured && (
            <div>
              <label
                htmlFor="admin-password-confirm"
                className="mb-1.5 block text-xs font-medium uppercase tracking-wider text-slate-400"
              >
                Passwort bestätigen
              </label>
              <input
                id="admin-password-confirm"
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                placeholder="Passwort wiederholen…"
                className="w-full rounded-lg border border-slate-800 bg-slate-950 px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
              />
            </div>
          )}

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
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:opacity-50"
          >
            <Shield className="h-4 w-4" />
            {loading ? 'Bitte warten…' : configured ? 'Anmelden' : 'Passwort speichern & öffnen'}
          </button>
        </form>

        <button
          type="button"
          onClick={onBackToPortal}
          className="mt-5 inline-flex w-full items-center justify-center gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs font-medium text-slate-400 transition hover:text-slate-200"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Zurück zum Nutzer-Portal
        </button>
      </div>
    </div>
  );
}

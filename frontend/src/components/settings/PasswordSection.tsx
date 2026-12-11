import React, { useState } from 'react';
import { Loader2 } from 'lucide-react';
import { api, HttpError, UnauthorizedError } from '../../api';
import { describeApiError, extractErrorMessage } from '../../errors';
import { btnPrimary, errorBox, h2, input, label, lead, okBox, panel } from '../ui';

export const MIN_PASSWORD_LENGTH = 6;

interface PasswordSectionProps {
  onUnauthorized: () => void;
}

function passwordErrorMessage(err: unknown): string {
  const status = err instanceof HttpError ? err.status : undefined;
  if (status === 403) return 'Aktuelles Passwort ist falsch.';
  if (status === 429) return 'Zu viele Fehlversuche. Bitte in 15 Minuten erneut versuchen.';
  if (status === 400) {
    return extractErrorMessage(
      err,
      `Das neue Passwort muss mindestens ${MIN_PASSWORD_LENGTH} Zeichen lang sein.`
    );
  }
  return describeApiError(err, 'Passwort konnte nicht geändert werden.');
}

const inputClass = `${input} w-full`;

export default function PasswordSection({ onUnauthorized }: PasswordSectionProps) {
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const clearMessages = () => {
    if (error) setError(null);
    if (success) setSuccess(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);

    if (!currentPassword) {
      setError('Bitte das aktuelle Passwort eingeben.');
      return;
    }
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      setError(`Das neue Passwort muss mindestens ${MIN_PASSWORD_LENGTH} Zeichen lang sein.`);
      return;
    }
    if (newPassword !== confirmPassword) {
      setError('Die beiden Passwörter stimmen nicht überein.');
      return;
    }

    setSaving(true);
    try {
      await api.changeAdminPassword(currentPassword, newPassword);
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
      setSuccess('Passwort wurde geändert. Du bleibst angemeldet.');
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        onUnauthorized();
        return;
      }
      setError(passwordErrorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  return (
    <section className={panel} aria-labelledby="password-heading">
      <div className="border-b border-line px-4 py-3">
        <h2 id="password-heading" className={h2}>
          Admin-Passwort ändern
        </h2>
        <p className={lead}>
          Mindestens {MIN_PASSWORD_LENGTH} Zeichen. Nach der Änderung bleibst du angemeldet.
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-3 px-4 py-4" noValidate>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <div>
            <label
              htmlFor="current-password"
              className={label}
            >
              Aktuelles Passwort
            </label>
            <input
              id="current-password"
              type="password"
              autoComplete="current-password"
              value={currentPassword}
              onChange={(e) => {
                setCurrentPassword(e.target.value);
                clearMessages();
              }}
              className={inputClass}
            />
          </div>
          <div>
            <label htmlFor="new-password" className={label}>
              Neues Passwort
            </label>
            <input
              id="new-password"
              type="password"
              autoComplete="new-password"
              minLength={MIN_PASSWORD_LENGTH}
              value={newPassword}
              onChange={(e) => {
                setNewPassword(e.target.value);
                clearMessages();
              }}
              className={inputClass}
            />
          </div>
          <div>
            <label
              htmlFor="confirm-new-password"
              className={label}
            >
              Neues Passwort bestätigen
            </label>
            <input
              id="confirm-new-password"
              type="password"
              autoComplete="new-password"
              value={confirmPassword}
              onChange={(e) => {
                setConfirmPassword(e.target.value);
                clearMessages();
              }}
              className={inputClass}
            />
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className={errorBox}
          >
            <span>{error}</span>
          </div>
        )}
        {success && (
          <div
            role="status"
            className={okBox}
          >
            <span>{success}</span>
          </div>
        )}

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving}
            className={btnPrimary}
          >
            {saving && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
            {saving ? 'Speichere…' : 'Passwort ändern'}
          </button>
        </div>
      </form>
    </section>
  );
}

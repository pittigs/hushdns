import React from 'react';
import { Loader2 } from 'lucide-react';
import { btnDangerSm, panel } from '../ui';

export function LoadingState({ label }: { label: string }) {
  return (
    <div
      role="status"
      className={`${panel} flex items-center gap-2 px-4 py-5 text-sm text-muted`}
    >
      <Loader2 className="h-4 w-4 animate-spin text-brand" aria-hidden="true" />
      {label}
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-danger/40 bg-danger/5 px-4 py-3 text-sm text-danger"
    >
      <span>{message}</span>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className={btnDangerSm}
        >
          Erneut versuchen
        </button>
      )}
    </div>
  );
}

interface TabStateProps {
  loaded: boolean;
  error?: string | null;
  loadingLabel: string;
  onRetry: () => void;
  children: React.ReactNode;
}

/**
 * Standard wrapper for an admin tab: spinner until the first load finished,
 * an error banner (with retry) whenever the last load failed, data otherwise.
 * Stale data stays visible below the banner if a refresh fails.
 */
export function TabState({ loaded, error, loadingLabel, onRetry, children }: TabStateProps) {
  return (
    <div className="space-y-4">
      {error && <ErrorBanner message={error} onRetry={onRetry} />}
      {!loaded && !error && <LoadingState label={loadingLabel} />}
      {loaded && children}
    </div>
  );
}

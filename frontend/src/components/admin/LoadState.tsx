import React from 'react';
import { AlertCircle, Loader2, RefreshCw } from 'lucide-react';

export function LoadingState({ label }: { label: string }) {
  return (
    <div
      role="status"
      className="flex items-center gap-2 rounded-2xl border border-slate-800 bg-slate-900/60 px-5 py-6 text-sm text-slate-400"
    >
      <Loader2 className="h-4 w-4 animate-spin text-emerald-400" aria-hidden="true" />
      {label}
    </div>
  );
}

export function ErrorBanner({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-300"
    >
      <span className="flex items-center gap-2">
        <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
        {message}
      </span>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 px-3 py-1.5 text-xs font-medium text-rose-200 transition hover:bg-rose-500/20"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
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

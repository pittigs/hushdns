import React from 'react';
import { btnPrimary, btnSecondary, errorBox } from './ui';

interface FullScreenErrorProps {
  message: string;
  actionLabel: string;
  onAction: () => void;
  onOpenPortal: () => void;
}

/** Replaces a whole page that cannot be shown; offers a way out instead of a blank screen. */
export default function FullScreenError({
  message,
  actionLabel,
  onAction,
  onOpenPortal,
}: FullScreenErrorProps) {
  return (
    <main className="flex min-h-screen items-center justify-center bg-paper px-4 text-ink">
      <div className="w-full max-w-md space-y-4">
        <div role="alert" className={errorBox}>
          {message}
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={onAction} className={btnPrimary}>
            {actionLabel}
          </button>
          <button type="button" onClick={onOpenPortal} className={btnSecondary}>
            Nutzer-Portal
          </button>
        </div>
      </div>
    </main>
  );
}

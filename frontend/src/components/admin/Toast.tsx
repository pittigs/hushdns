import React from 'react';
import type { ToastState } from './useToast';

export default function Toast({ toast }: { toast: ToastState | null }) {
  if (!toast) return null;
  return (
    <div
      role={toast.isError ? 'alert' : 'status'}
      aria-live={toast.isError ? 'assertive' : 'polite'}
      className={`fixed bottom-5 right-5 z-50 flex max-w-sm items-start gap-2 rounded-md border bg-surface px-4 py-2.5 text-sm ${
        toast.isError ? 'border-danger/50 text-danger' : 'border-line text-ink'
      }`}
    >
      <span
        aria-hidden="true"
        className={`mt-1.5 inline-block h-2 w-2 shrink-0 rounded-full ${
          toast.isError ? 'bg-danger' : 'bg-ok'
        }`}
      />
      {toast.text}
    </div>
  );
}

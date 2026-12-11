import React from 'react';
import type { ToastState } from './useToast';

export default function Toast({ toast }: { toast: ToastState | null }) {
  if (!toast) return null;
  return (
    <div
      role={toast.isError ? 'alert' : 'status'}
      aria-live={toast.isError ? 'assertive' : 'polite'}
      className={`fixed bottom-5 right-5 z-50 rounded-xl border bg-slate-900 px-4 py-2.5 text-sm font-medium shadow-xl ${
        toast.isError
          ? 'border-rose-500/40 text-rose-300'
          : 'border-emerald-500/30 text-emerald-300'
      }`}
    >
      {toast.text}
    </div>
  );
}

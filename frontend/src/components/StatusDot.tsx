import React from 'react';

export type StatusTone = 'ok' | 'warn' | 'danger' | 'muted' | 'signal';

const DOT: Record<StatusTone, string> = {
  ok: 'bg-ok',
  warn: 'bg-warn',
  danger: 'bg-danger',
  muted: 'bg-muted',
  signal: 'bg-signal',
};

/** Small coloured dot followed by text, e.g. "● Schutz aktiv". */
export default function StatusDot({
  tone,
  children,
  className = '',
}: {
  tone: StatusTone;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <span className={`inline-flex items-center gap-1.5 text-sm text-ink ${className}`}>
      <span aria-hidden="true" className={`inline-block h-2 w-2 shrink-0 rounded-full ${DOT[tone]}`} />
      {children}
    </span>
  );
}

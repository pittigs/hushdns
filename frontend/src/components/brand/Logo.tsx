import React from 'react';

interface LogoMarkProps {
  size?: number;
  className?: string;
  /** Accessible name. Without it the mark is decorative (aria-hidden). */
  title?: string;
}

/**
 * hushdns mark: a lowercase "h" whose second stroke stops early and ends in a
 * dot — a pause. Drawn in currentColor.
 */
export function LogoMark({ size = 24, className = '', title }: LogoMarkProps) {
  return (
    <svg
      viewBox="0 0 32 32"
      width={size}
      height={size}
      className={className}
      role={title ? 'img' : undefined}
      aria-hidden={title ? undefined : true}
      aria-label={title}
      focusable="false"
    >
      <path
        d="M9 4.5 V27.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="3.6"
        strokeLinecap="round"
      />
      <path
        d="M9 18.5 C9 13.6 12 11.5 15.8 11.5 C19.6 11.5 22.6 13.6 22.6 18.5 V20.5"
        fill="none"
        stroke="currentColor"
        strokeWidth="3.6"
        strokeLinecap="round"
      />
      <circle cx="22.6" cy="26.6" r="2.3" fill="currentColor" />
    </svg>
  );
}

interface WordmarkProps {
  className?: string;
  /** Height of the mark in px; the text scales with the surrounding font size. */
  markSize?: number;
}

/** Mark + "hushdns" in IBM Plex Sans 600. */
export function Wordmark({ className = '', markSize = 22 }: WordmarkProps) {
  return (
    <span className={`inline-flex items-center gap-1.5 text-brand ${className}`}>
      <LogoMark size={markSize} />
      <span className="font-sans font-semibold lowercase tracking-[-0.01em] text-ink">hushdns</span>
    </span>
  );
}

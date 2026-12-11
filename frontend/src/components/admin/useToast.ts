import { useCallback, useEffect, useRef, useState } from 'react';

export interface ToastState {
  text: string;
  isError?: boolean;
}

export type ShowToast = (text: string, isError?: boolean) => void;

/** A single auto-dismissing toast (3.5 s). */
export function useToast() {
  const [toast, setToast] = useState<ToastState | null>(null);
  const timerRef = useRef<number | null>(null);

  const showToast = useCallback<ShowToast>((text, isError = false) => {
    setToast({ text, isError });
    if (timerRef.current) {
      window.clearTimeout(timerRef.current);
    }
    timerRef.current = window.setTimeout(() => setToast(null), 3500);
  }, []);

  useEffect(() => {
    return () => {
      if (timerRef.current) window.clearTimeout(timerRef.current);
    };
  }, []);

  return { toast, showToast };
}

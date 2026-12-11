import type { ShowToast } from './useToast';

/** Callbacks every admin tab receives from the panel shell. */
export interface AdminTabContext {
  showToast: ShowToast;
  /**
   * Report a failed API call: 401 ends the session, everything else shows an
   * error toast with a German message (`fallback` plus server detail, or the
   * rate-limit message for 429).
   */
  reportError: (err: unknown, fallback: string) => void;
}

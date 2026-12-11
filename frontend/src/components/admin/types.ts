import type { ShowToast } from './useToast';

/** Callbacks every admin tab receives from the panel shell. */
export interface AdminTabContext {
  showToast: ShowToast;
  /** Handles session expiry (401) by notifying the app. */
  handleApiError: (err: unknown) => void;
}

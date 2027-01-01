import React from 'react';
import FullScreenError from './FullScreenError';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  onOpenPortal: () => void;
  /** Replaceable for tests; jsdom cannot reload a page. */
  onReload?: () => void;
}

/**
 * Catches render errors, above all a lazy chunk that no longer exists after an
 * update. React caches the failed import, so only a page reload helps.
 */
export default class ErrorBoundary extends React.Component<
  ErrorBoundaryProps,
  { failed: boolean }
> {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <FullScreenError
        message="Der Admin-Bereich konnte nicht geladen werden. Das kann nach einem Update von HushDNS passieren. Bitte die Seite neu laden."
        actionLabel="Neu laden"
        onAction={this.props.onReload ?? (() => window.location.reload())}
        onOpenPortal={this.props.onOpenPortal}
      />
    );
  }
}

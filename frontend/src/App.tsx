import React, { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { api, AuthStatus, UnauthorizedError } from './api';
import ErrorBoundary from './components/ErrorBoundary';
import FullScreenError from './components/FullScreenError';
import UserPortal from './components/UserPortal';
import { describeApiError } from './errors';

// Admin code is split into separate chunks so the user portal stays light.
const AdminAuthView = lazy(() => import('./components/AdminAuthView'));
const AdminPanel = lazy(() => import('./components/AdminPanel'));

function FullScreenMessage({ text }: { text: string }) {
  return (
    <div
      role="status"
      className="flex min-h-screen items-center justify-center bg-paper text-sm text-muted"
    >
      {text}
    </div>
  );
}

export default function App() {
  const [route, setRoute] = useState<'portal' | 'admin'>(() =>
    window.location.pathname.startsWith('/admin') ? 'admin' : 'portal'
  );
  const [authStatus, setAuthStatus] = useState<AuthStatus | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);

  const navigate = useCallback((next: 'portal' | 'admin') => {
    const targetPath = next === 'admin' ? '/admin' : '/';
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
    setRoute(next);
  }, []);

  const refreshAuth = useCallback(async () => {
    setAuthError(null);
    try {
      const status = await api.getAuthStatus();
      setAuthStatus(status);
    } catch (err) {
      if (err instanceof UnauthorizedError) {
        setAuthStatus({ configured: true, authenticated: false });
        return;
      }
      // The session state is unknown: do not pretend the user is logged out.
      setAuthStatus(null);
      setAuthError(describeApiError(err, 'Sitzung konnte nicht geprüft werden.'));
    }
  }, []);

  useEffect(() => {
    const handlePop = () => {
      setRoute(window.location.pathname.startsWith('/admin') ? 'admin' : 'portal');
    };
    window.addEventListener('popstate', handlePop);
    return () => window.removeEventListener('popstate', handlePop);
  }, []);

  useEffect(() => {
    if (route === 'admin') {
      refreshAuth();
    }
  }, [route, refreshAuth]);

  if (route === 'portal') {
    return <UserPortal onOpenAdmin={() => navigate('admin')} />;
  }

  if (authError) {
    return (
      <FullScreenError
        message={authError}
        actionLabel="Erneut versuchen"
        onAction={() => void refreshAuth()}
        onOpenPortal={() => navigate('portal')}
      />
    );
  }

  if (!authStatus) {
    return <FullScreenMessage text="Prüfe Sitzung…" />;
  }

  return (
    <ErrorBoundary onOpenPortal={() => navigate('portal')}>
      <Suspense fallback={<FullScreenMessage text="Lade Admin-Bereich…" />}>
        {authStatus.authenticated ? (
          <AdminPanel
            onOpenPortal={() => navigate('portal')}
            onUnauthorized={() =>
              setAuthStatus((prev) => ({
                configured: prev?.configured ?? true,
                authenticated: false,
              }))
            }
          />
        ) : (
          <AdminAuthView
            configured={authStatus.configured}
            onAuthenticated={refreshAuth}
            onBackToPortal={() => navigate('portal')}
          />
        )}
      </Suspense>
    </ErrorBoundary>
  );
}

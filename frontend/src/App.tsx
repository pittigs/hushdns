import React, { lazy, Suspense, useCallback, useEffect, useState } from 'react';
import { api, AuthStatus } from './api';
import UserPortal from './components/UserPortal';

// Admin code is split into separate chunks so the user portal stays light.
const AdminAuthView = lazy(() => import('./components/AdminAuthView'));
const AdminPanel = lazy(() => import('./components/AdminPanel'));

function FullScreenMessage({ text }: { text: string }) {
  return (
    <div
      role="status"
      className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400"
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

  const navigate = useCallback((next: 'portal' | 'admin') => {
    const targetPath = next === 'admin' ? '/admin' : '/';
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
    setRoute(next);
  }, []);

  const refreshAuth = useCallback(async () => {
    try {
      const status = await api.getAuthStatus();
      setAuthStatus(status);
    } catch {
      setAuthStatus({ configured: true, authenticated: false });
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

  if (!authStatus) {
    return <FullScreenMessage text="Prüfe Sitzung…" />;
  }

  return (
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
  );
}

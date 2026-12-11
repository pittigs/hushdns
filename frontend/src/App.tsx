import React, { useCallback, useEffect, useState } from 'react';
import { api, AuthStatus } from './api';
import UserPortal from './components/UserPortal';
import AdminAuthView from './components/AdminAuthView';
import AdminPanel from './components/AdminPanel';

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
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Prüfe Sitzung…
      </div>
    );
  }

  if (!authStatus.authenticated) {
    return (
      <AdminAuthView
        configured={authStatus.configured}
        onAuthenticated={refreshAuth}
        onBackToPortal={() => navigate('portal')}
      />
    );
  }

  return (
    <AdminPanel
      onOpenPortal={() => navigate('portal')}
      onUnauthorized={() =>
        setAuthStatus((prev) => ({ configured: prev?.configured ?? true, authenticated: false }))
      }
    />
  );
}

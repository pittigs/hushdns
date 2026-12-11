import { afterEach, describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import App from './App';
import { installFetchRoutes } from './test/fetchMock';

afterEach(() => {
  window.history.pushState({}, '', '/');
});

describe('App routing', () => {
  it('lazy-loads the admin login on /admin', async () => {
    window.history.pushState({}, '', '/admin');
    installFetchRoutes({
      '/api/auth/status': { body: { configured: true, authenticated: false } },
    });
    render(<App />);
    expect(await screen.findByRole('heading', { name: 'Admin-Anmeldung' })).toBeInTheDocument();
  });

  it('renders the user portal on /', async () => {
    installFetchRoutes({
      '/api/public/me': {
        body: {
          client_ip: '10.0.0.2',
          client_mac: null,
          global_paused: false,
          active_bypass: null,
          recent_requests: [],
        },
      },
    });
    render(<App />);
    expect(await screen.findByLabelText('Grund / Beschreibung (optional)')).toBeInTheDocument();
  });
});

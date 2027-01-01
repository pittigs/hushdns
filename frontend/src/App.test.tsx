import { afterEach, describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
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

  it('offers a retry instead of the login when the auth status fails (#34)', async () => {
    window.history.pushState({}, '', '/admin');
    let fail = true;
    installFetchRoutes({
      '/api/auth/status': () =>
        fail ? { status: 500, body: '' } : { body: { configured: true, authenticated: false } },
    });
    render(<App />);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Sitzung konnte nicht geprüft werden.'
    );
    expect(screen.queryByRole('heading', { name: 'Admin-Anmeldung' })).not.toBeInTheDocument();
    fail = false;
    await userEvent.setup().click(screen.getByRole('button', { name: 'Erneut versuchen' }));
    expect(await screen.findByRole('heading', { name: 'Admin-Anmeldung' })).toBeInTheDocument();
  });
});

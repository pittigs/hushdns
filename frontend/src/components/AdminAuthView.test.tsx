import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AdminAuthView from './AdminAuthView';
import { installFetchRoutes } from '../test/fetchMock';

function renderView(configured: boolean) {
  const onAuthenticated = vi.fn();
  render(
    <AdminAuthView
      configured={configured}
      onAuthenticated={onAuthenticated}
      onBackToPortal={vi.fn()}
    />
  );
  return { onAuthenticated };
}

async function fillSetup(token = 'tok', pw = 'secret1', confirm = pw) {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText('Einrichtungs-Token'), token);
  await user.type(screen.getByLabelText('Admin-Passwort'), pw);
  await user.type(screen.getByLabelText('Passwort bestätigen'), confirm);
  await user.click(screen.getByRole('button', { name: /Passwort speichern/ }));
}

describe('AdminAuthView – first run setup', () => {
  it('shows the setup token and confirm fields only when not configured', () => {
    renderView(false);
    expect(screen.getByLabelText('Einrichtungs-Token')).toBeInTheDocument();
    expect(screen.getByLabelText('Passwort bestätigen')).toBeInTheDocument();
  });

  it('hides the setup token field on the login screen', () => {
    renderView(true);
    expect(screen.queryByLabelText('Einrichtungs-Token')).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Passwort bestätigen')).not.toBeInTheDocument();
    expect(screen.getByLabelText('Admin-Passwort')).toBeInTheDocument();
  });

  it('validates matching passwords client-side without calling the API', async () => {
    const fetchMock = installFetchRoutes({});
    renderView(false);
    await fillSetup('tok', 'secret1', 'secret2');
    expect(
      await screen.findByText('Die beiden Passwörter stimmen nicht überein.')
    ).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    [403, 'Ungültiger Einrichtungs-Token. Bitte den Token aus dem Server-Log prüfen.'],
    [409, 'Das Admin-Passwort wurde bereits eingerichtet. Bitte neu laden und anmelden.'],
    [429, 'Zu viele Fehlversuche. Bitte in 15 Minuten erneut versuchen.'],
  ])('shows the right message for HTTP %i', async (status, message) => {
    installFetchRoutes({ 'POST /api/auth/setup': { status, body: 'err' } });
    const { onAuthenticated } = renderView(false);
    await fillSetup();
    expect(await screen.findByText(message)).toBeInTheDocument();
    expect(onAuthenticated).not.toHaveBeenCalled();
  });

  it('sends the trimmed token and calls onAuthenticated on success', async () => {
    const fetchMock = installFetchRoutes({
      'POST /api/auth/setup': { body: { ok: true, message: 'ok' } },
    });
    const { onAuthenticated } = renderView(false);
    await fillSetup('  my-token  ');
    expect(onAuthenticated).toHaveBeenCalled();
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect(JSON.parse(init.body as string).setup_token).toBe('my-token');
  });
});

describe('AdminAuthView – login', () => {
  async function login(pw = 'pw') {
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Admin-Passwort'), pw);
    await user.click(screen.getByRole('button', { name: 'Anmelden' }));
  }

  it('shows the lockout message on 429', async () => {
    installFetchRoutes({ 'POST /api/auth/login': { status: 429, body: 'locked' } });
    renderView(true);
    await login();
    expect(
      await screen.findByText('Zu viele Fehlversuche. Bitte in 15 Minuten erneut versuchen.')
    ).toBeInTheDocument();
  });

  it('shows the wrong password message on 401', async () => {
    installFetchRoutes({ 'POST /api/auth/login': { status: 401 } });
    renderView(true);
    await login();
    expect(
      await screen.findByText('Falsches Admin-Passwort. Bitte erneut versuchen.')
    ).toBeInTheDocument();
  });

  it('calls onAuthenticated on success', async () => {
    installFetchRoutes({ 'POST /api/auth/login': { body: { ok: true, message: 'ok' } } });
    const { onAuthenticated } = renderView(true);
    await login();
    expect(onAuthenticated).toHaveBeenCalled();
  });
});

describe('AdminAuthView – server errors', () => {
  it('does not claim a wrong password when the server is unreachable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      })
    );
    renderView(true);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText('Admin-Passwort'), 'pw');
    await user.click(screen.getByRole('button', { name: 'Anmelden' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Anmeldung fehlgeschlagen: Server nicht erreichbar.'
    );
  });
});

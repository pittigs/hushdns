import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import PasswordSection from './PasswordSection';
import { installFetchRoutes } from '../../test/fetchMock';

async function submit(current: string, next: string, confirm = next) {
  const user = userEvent.setup();
  if (current) await user.type(screen.getByLabelText('Aktuelles Passwort'), current);
  if (next) await user.type(screen.getByLabelText('Neues Passwort'), next);
  if (confirm) await user.type(screen.getByLabelText('Neues Passwort bestätigen'), confirm);
  await user.click(screen.getByRole('button', { name: 'Passwort ändern' }));
}

describe('PasswordSection', () => {
  it('rejects a too short new password without calling the API', async () => {
    const fetchMock = installFetchRoutes({});
    render(<PasswordSection onUnauthorized={vi.fn()} />);
    await submit('oldpass', '123');
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Das neue Passwort muss mindestens 6 Zeichen lang sein.'
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('rejects mismatching confirmation', async () => {
    const fetchMock = installFetchRoutes({});
    render(<PasswordSection onUnauthorized={vi.fn()} />);
    await submit('oldpass', 'newpass1', 'newpass2');
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Die beiden Passwörter stimmen nicht überein.'
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('sends current and new password and shows success', async () => {
    const fetchMock = installFetchRoutes({
      'POST /api/admin/password': { body: { ok: true, message: 'ok' } },
    });
    render(<PasswordSection onUnauthorized={vi.fn()} />);
    await submit('oldpass', 'newpass1');
    expect(await screen.findByRole('status')).toHaveTextContent('Passwort wurde geändert.');
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect(JSON.parse(init.body as string)).toEqual({
      current_password: 'oldpass',
      new_password: 'newpass1',
    });
    expect(screen.getByLabelText('Aktuelles Passwort')).toHaveValue('');
  });

  it.each([
    [403, 'Aktuelles Passwort ist falsch.'],
    [429, 'Zu viele Fehlversuche. Bitte in 15 Minuten erneut versuchen.'],
    [400, 'Passwort zu kurz'],
  ])('maps HTTP %i to a German message', async (status, message) => {
    installFetchRoutes({
      'POST /api/admin/password': { status, body: status === 400 ? 'Passwort zu kurz' : '' },
    });
    render(<PasswordSection onUnauthorized={vi.fn()} />);
    await submit('oldpass', 'newpass1');
    expect(await screen.findByRole('alert')).toHaveTextContent(message);
  });

  it('treats 401 as an expired session', async () => {
    installFetchRoutes({ 'POST /api/admin/password': { status: 401 } });
    const onUnauthorized = vi.fn();
    render(<PasswordSection onUnauthorized={onUnauthorized} />);
    await submit('oldpass', 'newpass1');
    await vi.waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
  });
});

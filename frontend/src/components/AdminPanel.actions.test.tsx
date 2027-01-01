import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AdminPanel from './AdminPanel';
import type { MockRoute } from '../test/fetchMock';
import { activeBypasses, installAdminMocks, stats } from '../test/fixtures';

async function renderTab(name: RegExp, overrides: Record<string, MockRoute> = {}) {
  const fetchMock = installAdminMocks(overrides);
  const user = userEvent.setup();
  render(<AdminPanel onOpenPortal={vi.fn()} onUnauthorized={vi.fn()} />);
  await screen.findByText('DNS-Anfragen gesamt');
  await user.click(screen.getByRole('tab', { name }));
  /** Bodies of all POST requests to a path. */
  const posts = (path: string) =>
    fetchMock.mock.calls
      .filter(([url, init]) => url === path && init?.method === 'POST')
      .map(([, init]) => JSON.parse(String(init?.body ?? 'null')));
  return { user, posts };
}

describe('Bypasses (#33)', () => {
  const CREATE = '/api/admin/bypasses';
  const APPROVE = '/api/admin/bypass-requests/7/approve';
  const DURATION_ERROR = /ganzen Minuten zwischen 1 und 10080/;

  it('a double click creates one bypass and locks the button while sending', async () => {
    let finish = () => {};
    const { user, posts } = await renderTab(/Freigaben/, {
      [`POST ${CREATE}`]: () =>
        new Promise((resolve) => {
          finish = () => resolve({ body: activeBypasses[0] });
        }),
    });
    await user.type(await screen.findByLabelText('IP-Adresse'), '10.0.0.5');
    const button = screen.getByRole('button', { name: 'Client freischalten' });
    fireEvent.click(button);
    fireEvent.click(button);
    fireEvent.submit(button.closest('form')!);
    expect(posts(CREATE)).toHaveLength(1);
    expect(button).toBeDisabled();
    finish();
    expect(await screen.findByText('Client-Freigabe aktiviert')).toBeInTheDocument();
    await vi.waitFor(() => expect(button).toBeEnabled());
  });

  it.each(['0', '-5', '1.5', '10081', ''])(
    'rejects a direct bypass of "%s" minutes before sending',
    async (value) => {
      const { user, posts } = await renderTab(/Freigaben/);
      await user.type(await screen.findByLabelText('IP-Adresse'), '10.0.0.5');
      fireEvent.change(screen.getByLabelText('Dauer in Minuten'), { target: { value } });
      await user.click(screen.getByRole('button', { name: 'Client freischalten' }));
      expect(await screen.findByRole('alert')).toHaveTextContent(DURATION_ERROR);
      expect(posts(CREATE)).toHaveLength(0);
    }
  );

  it.each([1, 10080])('accepts the limit of %i minutes', async (minutes) => {
    const { user, posts } = await renderTab(/Freigaben/);
    await user.type(await screen.findByLabelText('IP-Adresse'), '10.0.0.5');
    fireEvent.change(screen.getByLabelText('Dauer in Minuten'), { target: { value: minutes } });
    await user.click(screen.getByRole('button', { name: 'Client freischalten' }));
    await vi.waitFor(() => expect(posts(CREATE)).toHaveLength(1));
    expect(posts(CREATE)[0].duration_minutes).toBe(minutes);
  });

  it('sends null for an unlimited bypass, whatever the duration field says', async () => {
    const { user, posts } = await renderTab(/Freigaben/);
    await user.type(await screen.findByLabelText('IP-Adresse'), '10.0.0.5');
    fireEvent.change(screen.getByLabelText('Dauer in Minuten'), { target: { value: '0' } });
    await user.click(screen.getByRole('button', { name: 'Unbefristet' }));
    await user.click(screen.getByRole('button', { name: 'Client freischalten' }));
    await vi.waitFor(() => expect(posts(CREATE)).toHaveLength(1));
    expect(posts(CREATE)[0].duration_minutes).toBeNull();
  });

  it.each(['0', '2.5', '20000'])('rejects approving for "%s" minutes', async (value) => {
    const { user, posts } = await renderTab(/Freigaben/);
    fireEvent.change(await screen.findByLabelText(/Freigabedauer für Anfrage #7/), {
      target: { value },
    });
    await user.click(screen.getByRole('button', { name: /Genehmigen/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent(DURATION_ERROR);
    expect(posts(APPROVE)).toHaveLength(0);
  });

  it('shows the end time the server returned after approving', async () => {
    const expires_at = '2026-12-12T12:00:00Z';
    const end = new Date(expires_at).toLocaleString('de-DE', {
      dateStyle: 'short',
      timeStyle: 'short',
    });
    const { user } = await renderTab(/Freigaben/, {
      [`POST ${APPROVE}`]: { body: { ...activeBypasses[0], expires_at } },
    });
    await user.click(await screen.findByRole('button', { name: /Genehmigen/ }));
    expect(await screen.findByText(`Anfrage #7 genehmigt bis ${end}`)).toBeInTheDocument();
  });
});

describe('Blocklist downloads (#34)', () => {
  async function addList(body: unknown) {
    const { user } = await renderTab(/Blocklisten/, { 'POST /api/lists': { body } });
    await user.type(await screen.findByLabelText('Name der Blockliste'), 'Kaputt');
    await user.type(screen.getByLabelText('URL der Blockliste'), 'https://example.com/x.txt');
    await user.click(screen.getByRole('button', { name: 'Hinzufügen' }));
  }

  it('warns instead of reporting success when the download of a new list failed', async () => {
    await addList({ ok: true, message: 'x', failed: ['Kaputt'] });
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Blockliste hinzugefügt, aber der Download ist fehlgeschlagen: Kaputt'
    );
    expect(screen.queryByText(/geladen/)).not.toBeInTheDocument();
  });

  it('reports success when nothing failed', async () => {
    await addList({ ok: true, message: 'x', failed: [] });
    expect(await screen.findByText('Blockliste hinzugefügt & geladen')).toBeInTheDocument();
  });

  it('does not claim a download when an older server does not report failures', async () => {
    await addList({ ok: true, message: 'x' });
    expect(await screen.findByText('Blockliste hinzugefügt')).toBeInTheDocument();
  });

  it('names the lists that failed to refresh', async () => {
    const { user } = await renderTab(/Blocklisten/, {
      'POST /api/lists/refresh': { body: { ok: true, message: 'Refreshed', failed: ['A', 'B'] } },
    });
    await user.click(await screen.findByRole('button', { name: /jetzt aktualisieren/ }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Download fehlgeschlagen: A, B');
    expect(screen.queryByText('Refreshed')).not.toBeInTheDocument();
  });
});

describe('Unknown state and drafts (#34)', () => {
  it('does not claim active protection when the stats cannot be loaded', async () => {
    installAdminMocks({ '/api/stats': { status: 500, body: '' } });
    render(<AdminPanel onOpenPortal={vi.fn()} onUnauthorized={vi.fn()} />);
    expect(screen.queryByText('Schutz aktiv')).not.toBeInTheDocument();
    await screen.findByRole('alert');
    expect(screen.queryByText('Schutz aktiv')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Status unbekannt/ })).toBeDisabled();
  });

  it('withdraws "Schutz aktiv" when a later stats request fails', async () => {
    let fail = false;
    const { user } = await renderTab(/Regeln/, {
      '/api/stats': () => (fail ? { status: 500, body: '' } : { body: stats }),
    });
    expect(screen.getByRole('button', { name: /Schutz aktiv/ })).toBeEnabled();
    fail = true;
    // Deleting a rule reloads the stats.
    await user.click(await screen.findByRole('button', { name: /bad.example.com entfernen/ }));
    expect(await screen.findByRole('button', { name: /Status unbekannt/ })).toBeDisabled();
  });

  it('keeps unsaved upstream edits when switching tabs', async () => {
    const { user } = await renderTab(/Einstellungen/);
    const field = () => screen.findByLabelText('Benutzerdefinierter Upstream-Server');
    await screen.findByRole('button', { name: 'https://doh.dns.sb/dns-query entfernen' });
    await user.type(await field(), 'doq://dns.example:853');
    await user.click(screen.getAllByRole('button', { name: 'Hinzufügen' })[0]);
    await user.type(await field(), 'udp://9.9');
    expect(screen.getByText('Ungespeicherte Änderungen')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: /Regeln/ }));
    await user.click(screen.getByRole('tab', { name: /Einstellungen/ }));

    expect(await screen.findByText('doq://dns.example:853')).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: 'https://doh.dns.sb/dns-query entfernen' })
    ).toBeInTheDocument();
    expect(screen.getByText('Ungespeicherte Änderungen')).toBeInTheDocument();
    expect(await field()).toHaveValue('udp://9.9');
  });

  it('saves a doq:// upstream and clears the draft', async () => {
    const saved = ['https://doh.dns.sb/dns-query', 'quic://dns.example:853'];
    const { user, posts } = await renderTab(/Einstellungen/, {
      'POST /api/admin/upstreams': { body: { ok: true, upstreams: saved } },
    });
    await screen.findByRole('button', { name: 'https://doh.dns.sb/dns-query entfernen' });
    await user.type(
      screen.getByLabelText('Benutzerdefinierter Upstream-Server'),
      'doq://dns.example:853'
    );
    await user.click(screen.getAllByRole('button', { name: 'Hinzufügen' })[0]);
    await user.click(screen.getByRole('button', { name: /Änderungen speichern/ }));
    expect(await screen.findByText('quic://dns.example:853')).toBeInTheDocument();
    expect(posts('/api/admin/upstreams')).toEqual([
      { upstreams: ['https://doh.dns.sb/dns-query', 'doq://dns.example:853'] },
    ]);
    expect(screen.queryByText('Ungespeicherte Änderungen')).not.toBeInTheDocument();
  });
});

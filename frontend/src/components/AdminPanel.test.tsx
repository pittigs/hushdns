import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AdminPanel from './AdminPanel';
import { bypassRequests, FakeWebSocket, installAdminMocks } from '../test/fixtures';

function renderPanel() {
  const onUnauthorized = vi.fn();
  render(<AdminPanel onOpenPortal={vi.fn()} onUnauthorized={onUnauthorized} />);
  return { onUnauthorized, user: userEvent.setup() };
}

async function openTab(user: ReturnType<typeof userEvent.setup>, name: RegExp) {
  await user.click(screen.getByRole('tab', { name }));
}

describe('AdminPanel smoke tests', () => {
  it('renders the dashboard with KPIs, top lists and upstreams', async () => {
    installAdminMocks();
    renderPanel();
    expect(await screen.findByText('DNS-Anfragen gesamt')).toBeInTheDocument();
    expect(screen.getByText('1.234')).toBeInTheDocument();
    expect(screen.getByText('ads.example.com')).toBeInTheDocument();
    expect(screen.getByText('Top Clients')).toBeInTheDocument();
    expect(
      screen.getByText('Aktive Upstream-DNS-Server (Prioritätsreihenfolge)')
    ).toBeInTheDocument();
  });

  it('formats dashboard numbers the German way', async () => {
    installAdminMocks();
    renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    // block_rate 16.2 → "16,2 %", avg_latency_ms 12.5 → "12,50 ms". The narrow no-break
    // space is collapsed to a plain space by the default text normalizer.
    expect(screen.getAllByText('16,2 %').length).toBeGreaterThan(0);
    expect(screen.getByText('12,50 ms')).toBeInTheDocument();
    expect(
      screen.getByRole('img', { name: /Verteilung der DNS-Anfragen nach Status: Blockiert 200/ })
    ).toBeInTheDocument();
  });

  it('opens the live WebSocket without a token in the URL', async () => {
    installAdminMocks();
    renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    expect(FakeWebSocket.urls.length).toBeGreaterThan(0);
    for (const url of FakeWebSocket.urls) {
      expect(url).toMatch(/\/api\/ws$/);
      expect(url).not.toMatch(/token/i);
    }
  });

  it('renders the bypass tab with pending requests, active bypasses and history', async () => {
    installAdminMocks();
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Freigaben/);
    expect(await screen.findByText('Offene Nutzer-Anfragen')).toBeInTheDocument();
    expect(screen.getByText('192.168.1.50')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Genehmigen/ })).toBeInTheDocument();
    expect(screen.getByText('Aktive Client-Freigaben (1)')).toBeInTheDocument();
    expect(screen.getByText('Verlauf entschiedener Anfragen')).toBeInTheDocument();
  });

  it('renders the query log with a quick allow action', async () => {
    installAdminMocks();
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Live Query-Log/);
    const row = (await screen.findByText('tracker.example.net')).closest('tr')!;
    expect(within(row).getByText('Blockiert')).toBeInTheDocument();
    expect(within(row).getByRole('button', { name: /Erlauben/ })).toBeInTheDocument();
  });

  it('renders the rules tab', async () => {
    installAdminMocks();
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Regeln/);
    expect(await screen.findByText('bad.example.com')).toBeInTheDocument();
    expect(screen.getByText('Blacklist', { selector: 'span' })).toBeInTheDocument();
  });

  it('renders the blocklists tab', async () => {
    installAdminMocks();
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Blocklisten/);
    expect(await screen.findByText('StevenBlack')).toBeInTheDocument();
    expect(screen.getByRole('switch')).toHaveAttribute('aria-checked', 'true');
  });

  it('renders the settings tab with upstreams and local DNS', async () => {
    installAdminMocks();
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Einstellungen/);
    expect(await screen.findByText('Upstream-DNS-Server (DoH / DoQ / UDP)')).toBeInTheDocument();
    expect(await screen.findByText('nas.home.arpa')).toBeInTheDocument();
    expect(screen.getByText('Lokale DNS-Einträge (LAN-Hostnames)')).toBeInTheDocument();
  });

  it('reports a session expiry via onUnauthorized', async () => {
    installAdminMocks({ '/api/stats': { status: 401 } });
    const { onUnauthorized } = renderPanel();
    await vi.waitFor(() => expect(onUnauthorized).toHaveBeenCalled());
  });
});

describe('Bypass requests – MAC verification badge', () => {
  async function openBypasses(macVerified: boolean | undefined) {
    const req = { ...bypassRequests[0], mac_verified: macVerified };
    if (macVerified === undefined) delete req.mac_verified;
    installAdminMocks({ '/api/admin/bypass-requests': { body: [req] } });
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Freigaben/);
    await screen.findByText('192.168.1.50');
  }

  it('shows "MAC unverifiziert" with an explanation when mac_verified is false', async () => {
    await openBypasses(false);
    const badge = screen.getByText('MAC unverifiziert');
    expect(badge).toHaveAttribute('title', expect.stringContaining('vor dem Genehmigen prüfen'));
  });

  it('shows no badge for verified MACs', async () => {
    await openBypasses(true);
    expect(screen.queryByText('MAC unverifiziert')).not.toBeInTheDocument();
  });

  it('shows no badge when the server does not report mac_verified', async () => {
    await openBypasses(undefined);
    expect(screen.queryByText('MAC unverifiziert')).not.toBeInTheDocument();
  });
});

describe('Loading and error states', () => {
  it('shows an error banner with retry when a tab fails to load', async () => {
    let fail = true;
    installAdminMocks({
      '/api/rules': () => (fail ? { status: 500, body: 'db locked' } : { body: [] }),
    });
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Regeln/);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Regeln konnten nicht geladen werden: db locked'
    );
    fail = false;
    await user.click(screen.getByRole('button', { name: /Erneut versuchen/ }));
    expect(await screen.findByText('Noch keine eigenen Regeln angelegt.')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('shows a loading state until the dashboard data arrives', async () => {
    installAdminMocks();
    renderPanel();
    expect(screen.getByText('Lade Dashboard…')).toBeInTheDocument();
    expect(await screen.findByText('DNS-Anfragen gesamt')).toBeInTheDocument();
  });

  it('shows a toast with the rate limit message when an action gets 429', async () => {
    installAdminMocks({ 'POST /api/rules': { status: 429, body: 'slow' } });
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Regeln/);
    await user.type(await screen.findByPlaceholderText('z. B. ads.example.com'), 'x.com');
    await user.click(screen.getByRole('button', { name: /Hinzufügen/ }));
    expect(
      await screen.findByText('Zu viele Anfragen. Bitte kurz warten und erneut versuchen.')
    ).toBeInTheDocument();
  });

  it('shows an error banner in settings when loading fails, but keeps the password form', async () => {
    installAdminMocks({ '/api/admin/upstreams': { status: 500, body: 'boom' } });
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Einstellungen/);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Einstellungen konnten nicht geladen werden: boom'
    );
    expect(screen.getByText('Admin-Passwort ändern')).toBeInTheDocument();
  });
});

describe('Accessibility', () => {
  it('exposes the tabs as a keyboard navigable tablist', async () => {
    installAdminMocks();
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    const dashboard = screen.getByRole('tab', { name: /Dashboard/ });
    expect(dashboard).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tabpanel')).toHaveAttribute('aria-labelledby', dashboard.id);
    dashboard.focus();
    await user.keyboard('{ArrowRight}');
    const bypasses = screen.getByRole('tab', { name: /Freigaben/ });
    expect(bypasses).toHaveAttribute('aria-selected', 'true');
    expect(bypasses).toHaveFocus();
    await user.keyboard('{End}');
    expect(screen.getByRole('tab', { name: /Einstellungen/ })).toHaveFocus();
  });

  it.each([/Freigaben/, /Live Query-Log/, /Regeln/, /Blocklisten/, /Einstellungen/])(
    'every form control and button in %s has an accessible name',
    async (tabName) => {
      installAdminMocks();
      const { user } = renderPanel();
      await screen.findByText('DNS-Anfragen gesamt');
      await openTab(user, tabName);
      await screen.findByRole('tabpanel');
      // wait for async tab content
      await vi.waitFor(() =>
        expect(
          screen.getByRole('tabpanel').querySelectorAll('input, select').length
        ).toBeGreaterThan(0)
      );
      const panel = screen.getByRole('tabpanel');
      for (const el of panel.querySelectorAll('input, select, button')) {
        expect(el).toHaveAccessibleName();
      }
    }
  );
});

describe('Bypass requests – already decided', () => {
  it('explains a 409 and reloads the list instead of showing a generic error', async () => {
    const fetchMock = installAdminMocks({
      'POST /api/admin/bypass-requests/7/approve': { status: 409, body: '' },
    });
    const { user } = renderPanel();
    await screen.findByText('DNS-Anfragen gesamt');
    await openTab(user, /Freigaben/);
    await screen.findByText('192.168.1.50');
    const listCallsBefore = fetchMock.mock.calls.filter(
      ([url]) => String(url).split('?')[0] === '/api/admin/bypass-requests'
    ).length;

    await user.click(screen.getByRole('button', { name: /Genehmigen/ }));

    expect(
      await screen.findByText('Anfrage #7 wurde bereits bearbeitet. Liste aktualisiert.')
    ).toBeInTheDocument();
    const listCallsAfter = fetchMock.mock.calls.filter(
      ([url]) => String(url).split('?')[0] === '/api/admin/bypass-requests'
    ).length;
    expect(listCallsAfter).toBeGreaterThan(listCallsBefore);
  });
});

import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import AdminPanel from './AdminPanel';
import { FakeWebSocket, installAdminMocks } from '../test/fixtures';

function renderPanel() {
  const onUnauthorized = vi.fn();
  render(<AdminPanel onOpenPortal={vi.fn()} onUnauthorized={onUnauthorized} />);
  return { onUnauthorized, user: userEvent.setup() };
}

async function openTab(user: ReturnType<typeof userEvent.setup>, name: RegExp) {
  await user.click(screen.getByRole('button', { name }));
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

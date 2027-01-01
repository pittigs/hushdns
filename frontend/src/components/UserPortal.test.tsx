import { describe, expect, it, vi } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import UserPortal from './UserPortal';
import { installFetchRoutes } from '../test/fetchMock';

describe('UserPortal', () => {
  it('renders the request form with labelled controls', async () => {
    installFetchRoutes({
      '/api/public/me': {
        body: {
          client_ip: '192.168.1.20',
          client_mac: null,
          global_paused: false,
          active_bypass: null,
          recent_requests: [],
        },
      },
    });
    render(<UserPortal onOpenAdmin={vi.fn()} />);
    expect(await screen.findByLabelText('Gerätename (optional)')).toBeInTheDocument();
    expect(screen.getByLabelText(/MAC-Adresse/)).toBeInTheDocument();
    expect(screen.getByLabelText('Grund / Beschreibung (optional)')).toBeInTheDocument();
    expect(screen.getByLabelText('Gewünschte Dauer (Minuten)')).toBeInTheDocument();
    for (const el of document.querySelectorAll('input, select, button')) {
      expect(el).toHaveAccessibleName();
    }
  });

  it('shows a German notice when the device status cannot be loaded', async () => {
    installFetchRoutes({ '/api/public/me': { status: 503, body: '' } });
    render(<UserPortal onOpenAdmin={vi.fn()} />);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Gerätestatus konnte nicht geladen werden');
    expect(alert).toHaveTextContent('Es wird automatisch erneut versucht');
  });
});

const me = {
  client_ip: '192.168.1.20',
  client_mac: null,
  global_paused: false,
  active_bypass: null,
  recent_requests: [],
};

describe('UserPortal – 429 on a request (#33)', () => {
  async function submitWith(headers?: Record<string, string>) {
    installFetchRoutes({
      '/api/public/me': { body: me },
      'POST /api/public/bypass-requests': { status: 429, body: '', headers },
    });
    render(<UserPortal onOpenAdmin={vi.fn()} />);
    await screen.findByText('Schutz aktiv');
    await userEvent.setup().click(screen.getByRole('button', { name: /anfragen/ }));
    return screen.findByRole('alert');
  }

  it('names the hourly limit and the waiting time when Retry-After is sent', async () => {
    const alert = await submitWith({ 'Retry-After': '1230' });
    expect(alert).toHaveTextContent(
      'Zu viele Anfragen in der letzten Stunde. Bitte in etwa 21 Minuten erneut versuchen.'
    );
  });

  it('names the three open requests when Retry-After is missing', async () => {
    expect(await submitWith()).toHaveTextContent('Es sind bereits 3 offene Anfragen');
  });
});

describe('UserPortal – unknown protection status (#34)', () => {
  it('does not claim active protection while loading or after an error', async () => {
    installFetchRoutes({ '/api/public/me': { status: 500, body: '' } });
    render(<UserPortal onOpenAdmin={vi.fn()} />);
    expect(screen.getByText('Status wird ermittelt…')).toBeInTheDocument();
    expect(screen.queryByText('Schutz aktiv')).not.toBeInTheDocument();
    expect(await screen.findByText('Status unbekannt')).toBeInTheDocument();
    expect(screen.queryByText('Schutz aktiv')).not.toBeInTheDocument();
  });

  it('withdraws "Schutz aktiv" when a later poll fails', async () => {
    vi.useFakeTimers();
    try {
      let fail = false;
      installFetchRoutes({
        '/api/public/me': () => (fail ? { status: 500, body: '' } : { body: me }),
      });
      render(<UserPortal onOpenAdmin={vi.fn()} />);
      await act(() => vi.advanceTimersByTimeAsync(0));
      expect(screen.getByText('Schutz aktiv')).toBeInTheDocument();
      fail = true;
      await act(() => vi.advanceTimersByTimeAsync(5000));
      expect(screen.getByText('Status unbekannt')).toBeInTheDocument();
      expect(screen.queryByText('Schutz aktiv')).not.toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});

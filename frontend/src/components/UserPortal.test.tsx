import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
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

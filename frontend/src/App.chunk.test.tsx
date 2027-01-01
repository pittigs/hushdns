import { afterEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import App from './App';
import ErrorBoundary from './components/ErrorBoundary';
import { installFetchRoutes } from './test/fetchMock';

// The chunk is gone, as after an update of the server.
vi.mock('./components/AdminAuthView', () => {
  throw new TypeError('Failed to fetch dynamically imported module');
});

afterEach(() => {
  window.history.pushState({}, '', '/');
});

describe('Failed lazy chunk (#34)', () => {
  it('shows an error with a reload button instead of a blank page', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {}); // React logs caught errors
    window.history.pushState({}, '', '/admin');
    installFetchRoutes({
      '/api/auth/status': { body: { configured: true, authenticated: false } },
    });
    render(<App />);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Der Admin-Bereich konnte nicht geladen werden.'
    );
    expect(screen.getByRole('button', { name: 'Neu laden' })).toBeInTheDocument();
  });

  it('reloads the page on "Neu laden"', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReload = vi.fn();
    const Broken = () => {
      throw new Error('broken');
    };
    render(
      <ErrorBoundary onOpenPortal={vi.fn()} onReload={onReload}>
        <Broken />
      </ErrorBoundary>
    );
    await userEvent.setup().click(screen.getByRole('button', { name: 'Neu laden' }));
    expect(onReload).toHaveBeenCalledTimes(1);
  });
});

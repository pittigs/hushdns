import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { LogoMark, Wordmark } from './Logo';

describe('Logo', () => {
  it('hides the mark from assistive tech unless it has a title', () => {
    const { container } = render(<LogoMark />);
    expect(container.querySelector('svg')).toHaveAttribute('aria-hidden', 'true');
    render(<LogoMark title="hushdns" />);
    expect(screen.getByRole('img', { name: 'hushdns' })).toBeInTheDocument();
  });

  it('renders the wordmark text', () => {
    render(<Wordmark />);
    expect(screen.getByText('hushdns')).toBeInTheDocument();
  });
});

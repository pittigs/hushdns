import { describe, expect, it } from 'vitest';
import { getProtocolBadge, validateUpstreamUrl } from './settingsUtils';

describe('validateUpstreamUrl', () => {
  it.each(['https://a.example/dns-query', 'quic://a.example', 'doq://a.example', 'udp://1.1.1.1'])(
    'accepts %s',
    (url) => expect(validateUpstreamUrl(url)).toBeNull()
  );

  it('rejects other schemes and missing hosts', () => {
    expect(validateUpstreamUrl('tcp://1.1.1.1')).toContain('doq://');
    expect(validateUpstreamUrl('doq://')).not.toBeNull();
  });
});

it('labels doq:// as DoQ', () => {
  expect(getProtocolBadge('doq://a.example').label).toBe('DoQ');
});

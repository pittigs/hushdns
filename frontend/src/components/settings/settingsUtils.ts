export interface UpstreamPreset {
  label: string;
  url: string;
}

export const UPSTREAM_PRESETS: UpstreamPreset[] = [
  { label: 'DNS.SB DoH', url: 'https://doh.dns.sb/dns-query' },
  { label: 'DNS.SB UDP', url: 'udp://185.222.222.222:53' },
  { label: 'AdGuard Unfiltered DoQ', url: 'quic://unfiltered.adguard-dns.com:853' },
  { label: 'Cloudflare DoH', url: 'https://cloudflare-dns.com/dns-query' },
  { label: 'Quad9 DoH', url: 'https://dns.quad9.net/dns-query' },
];

export function validateUpstreamUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Bitte eine Upstream-URL eingeben.';
  }
  const lower = trimmed.toLowerCase();
  const hasValidScheme = ['https://', 'quic://', 'doq://', 'udp://'].some((scheme) =>
    lower.startsWith(scheme)
  );
  if (!hasValidScheme) {
    return 'Upstream muss mit https://, quic://, doq:// oder udp:// beginnen.';
  }
  const afterScheme = trimmed.slice(trimmed.indexOf('://') + 3).trim();
  if (!afterScheme || /\s/.test(trimmed)) {
    return 'Bitte eine gültige Upstream-Adresse ohne Leerzeichen angeben.';
  }
  return null;
}

/** Protocol label + text colour; plain UDP is unencrypted and shown in warn. */
export function getProtocolBadge(upstream: string): { label: string; badgeClass: string } {
  const lower = upstream.toLowerCase();
  if (lower.startsWith('https://')) {
    return {
      label: 'DoH',
      badgeClass: 'text-ink',
    };
  }
  if (lower.startsWith('quic://') || lower.startsWith('doq://')) {
    return {
      label: 'DoQ',
      badgeClass: 'text-ink',
    };
  }
  if (lower.startsWith('udp://')) {
    return {
      label: 'UDP',
      badgeClass: 'text-warn',
    };
  }
  return {
    label: 'DNS',
    badgeClass: 'text-muted',
  };
}

export function isValidIpv4(ip: string): boolean {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!match) return false;
  return match.slice(1).every((part) => {
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

export function isLikelyIpv6(ip: string): boolean {
  return ip.includes(':') && /^[0-9a-fA-F:.]+$/.test(ip);
}

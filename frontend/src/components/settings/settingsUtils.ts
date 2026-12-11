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

export function extractErrorMessage(err: unknown, fallback: string): string {
  if (!(err instanceof Error) || !err.message) return fallback;
  try {
    const parsed: unknown = JSON.parse(err.message);
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'error' in parsed &&
      typeof (parsed as { error: unknown }).error === 'string'
    ) {
      return (parsed as { error: string }).error;
    }
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      'message' in parsed &&
      typeof (parsed as { message: unknown }).message === 'string'
    ) {
      return (parsed as { message: string }).message;
    }
  } catch {
    // Plain text error body
  }
  return err.message;
}

export function validateUpstreamUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) {
    return 'Bitte eine Upstream-URL eingeben.';
  }
  const lower = trimmed.toLowerCase();
  const hasValidScheme =
    lower.startsWith('https://') || lower.startsWith('quic://') || lower.startsWith('udp://');
  if (!hasValidScheme) {
    return 'Upstream muss mit https://, quic:// oder udp:// beginnen.';
  }
  const afterScheme = trimmed.slice(trimmed.indexOf('://') + 3).trim();
  if (!afterScheme || /\s/.test(trimmed)) {
    return 'Bitte eine gültige Upstream-Adresse ohne Leerzeichen angeben.';
  }
  return null;
}

export function getProtocolBadge(upstream: string): { label: string; badgeClass: string } {
  const lower = upstream.toLowerCase();
  if (lower.startsWith('https://')) {
    return {
      label: 'DoH',
      badgeClass: 'bg-emerald-500/15 text-emerald-300 ring-emerald-500/30',
    };
  }
  if (lower.startsWith('quic://')) {
    return {
      label: 'DoQ',
      badgeClass: 'bg-indigo-500/15 text-indigo-300 ring-indigo-500/30',
    };
  }
  if (lower.startsWith('udp://')) {
    return {
      label: 'UDP',
      badgeClass: 'bg-amber-500/15 text-amber-300 ring-amber-500/30',
    };
  }
  return {
    label: 'DNS',
    badgeClass: 'bg-slate-700/60 text-slate-300 ring-slate-600/50',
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

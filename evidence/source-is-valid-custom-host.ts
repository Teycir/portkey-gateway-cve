// === SOURCE EXCERPT: src/middlewares/requestValidator/index.ts — isValidCustomHost ===
// Line 260

export function isValidCustomHost(customHost: string, c?: Context) {
  try {
    const value = customHost.trim().toLowerCase();
    if (!value) return false;
    if (VALIDATION_PATTERNS.CONTROL_CHARS.test(customHost)) return false;
    if (value.indexOf('api.portkey') > -1) return false;
    if (DISALLOWED_SCHEMES.some((scheme) => value.startsWith(scheme)))
      return false;

    const url = new URL(customHost);
    const protocol = url.protocol;
    if (protocol !== 'http:' && protocol !== 'https:') return false;
    if (url.username || url.password) return false;
    if (customHost.includes('@')) return false;

    const host = url.hostname;
    if (!host) return false;
    if (host.includes('%')) return false;
    if (VALIDATION_PATTERNS.SUSPICIOUS_CHARS.test(host)) return false;
    if (!VALIDATION_PATTERNS.HOMOGRAPH_ATTACK.test(host)) return false;
    if (host.endsWith('.')) return false;

    const hostParts = host.split('.');
    if (hostParts.length > 10) return false;

    const trustedHosts = TRUSTED_CUSTOM_HOSTS(c);
    const isTrustedHost =
      trustedHosts.has(host) ||
      (trustedHosts.has('localhost') && host.endsWith('.localhost'));

    if (isTrustedHost) {
      if (url.port && !isValidPort(url.port)) return false;
      return true;
    }

    // Blocked hosts and cloud metadata endpoints
    if (BLOCKED_HOSTS.includes(host as any)) return false;
    if (host.startsWith('169.254.169.') || host.startsWith('fd00:ec2::'))
      return false;

    // Blocked internal TLDs
    if (BLOCKED_TLDS.some((tld) => host.endsWith(tld) && host !== 'localhost'))
      return false;

    // Block private/reserved IPv4
    if (isIPv4(hostParts) && (isPrivateIPv4(host) || isReservedIPv4(host)))
      return false;

    // Block alternative IP representations
    if (isAlternativeIPRepresentation(host, hostParts)) return false;

    // Block private/reserved IPv6 and IPv4-mapped IPv6
    if (host.includes(':')) {
      if (isLocalOrPrivateIPv6(host)) return false;
      const ipv4Match =
        host.match(VALIDATION_PATTERNS.IPV6_MAPPED_IPV4) ||
        host.match(VALIDATION_PATTERNS.IPV6_EMBEDDED_IPV4);
      if (ipv4Match) {
        const ip4 = ipv4Match[1];
        if (isPrivateIPv4(ip4) || isReservedIPv4(ip4)) return false;
      }
    }

    // Validate port if present
    if (url.port && !isValidPort(url.port)) return false;

    return true;
  } catch {
    return false;
  }
}

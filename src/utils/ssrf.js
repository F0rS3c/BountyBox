const dns = require('dns').promises;
const net = require('net');

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata',
  '169.254.169.254'
]);

const BLOCKED_SUFFIXES = ['.local', '.internal', '.localhost', '.localdomain', '.home.arpa'];

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((n) => parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function inCidr(ipInt, baseStr, maskBits) {
  const baseInt = ipv4ToInt(baseStr);
  if (baseInt === null) return false;
  const mask = maskBits === 0 ? 0 : (~0 << (32 - maskBits)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

function isPrivateIPv4(ip) {
  const ipInt = ipv4ToInt(ip);
  if (ipInt === null) return true;
  return (
    inCidr(ipInt, '0.0.0.0', 8) ||
    inCidr(ipInt, '10.0.0.0', 8) ||
    inCidr(ipInt, '100.64.0.0', 10) ||
    inCidr(ipInt, '127.0.0.0', 8) ||
    inCidr(ipInt, '169.254.0.0', 16) ||
    inCidr(ipInt, '172.16.0.0', 12) ||
    inCidr(ipInt, '192.0.0.0', 24) ||
    inCidr(ipInt, '192.0.2.0', 24) ||
    inCidr(ipInt, '192.168.0.0', 16) ||
    inCidr(ipInt, '198.18.0.0', 15) ||
    inCidr(ipInt, '198.51.100.0', 24) ||
    inCidr(ipInt, '203.0.113.0', 24) ||
    inCidr(ipInt, '224.0.0.0', 4) ||
    inCidr(ipInt, '240.0.0.0', 4)
  );
}

function isPrivateIp(ip) {
  if (!ip || typeof ip !== 'string') return true;
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIdx = clean.indexOf('%');
  const addr = zoneIdx !== -1 ? clean.slice(0, zoneIdx) : clean;

  const version = net.isIP(addr);
  if (version === 4) {
    return isPrivateIPv4(addr);
  }
  if (version === 6) {
    if (addr === '::' || addr === '::1') return true;
    if (addr.startsWith('::ffff:')) {
      const v4 = addr.slice(7);
      if (net.isIP(v4) === 4) return isPrivateIPv4(v4);
    }
    // fc00::/7 (Unique local), fe80::/10 (Link-local), ff00::/8 (Multicast)
    if (addr.startsWith('fc') || addr.startsWith('fd')) return true;
    if (addr.startsWith('fe8') || addr.startsWith('fe9') || addr.startsWith('fea') || addr.startsWith('feb')) return true;
    if (addr.startsWith('ff')) return true;
    return false;
  }
  return true;
}

function isBlockedHostname(hostname) {
  if (!hostname || typeof hostname !== 'string') return true;
  const lower = hostname.trim().toLowerCase().replace(/\.$/, '');
  if (!lower) return true;
  if (BLOCKED_HOSTNAMES.has(lower)) return true;
  if (BLOCKED_SUFFIXES.some((s) => lower.endsWith(s))) return true;
  if (net.isIP(lower)) {
    return isPrivateIp(lower);
  }
  return false;
}

/**
 * Extracts a clean hostname/domain from a domain or URL string.
 */
function extractDomain(input) {
  if (!input || typeof input !== 'string') {
    throw new Error('Target domain is required.');
  }
  let raw = input.trim();
  if (!raw) throw new Error('Target domain is required.');

  if (/^https?:\/\//i.test(raw)) {
    const parsed = new URL(raw);
    raw = parsed.hostname;
  } else {
    raw = raw.split('/')[0].split('?')[0].split('#')[0].split(':')[0];
  }

  raw = raw.toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');

  if (isBlockedHostname(raw)) {
    throw new Error(`Target "${raw}" is blocked by SSRF policy.`);
  }

  if (!net.isIP(raw) && !/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(raw)) {
    throw new Error(`Invalid domain name: "${raw}".`);
  }

  return raw;
}

/**
 * Validates that a hostname does not resolve to any private/reserved IP.
 */
async function assertHostnameResolvesPublic(hostname) {
  if (isBlockedHostname(hostname)) {
    throw new Error(`Target "${hostname}" is blocked by SSRF policy.`);
  }
  if (net.isIP(hostname)) {
    if (isPrivateIp(hostname)) {
      throw new Error(`IP "${hostname}" is blocked by SSRF policy.`);
    }
    return [hostname];
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records || records.length === 0) {
    throw new Error(`Could not resolve host "${hostname}".`);
  }
  for (const rec of records) {
    if (isPrivateIp(rec.address)) {
      throw new Error(`Host "${hostname}" resolves to a private or reserved IP (${rec.address}), blocked by SSRF policy.`);
    }
  }
  return records.map((r) => r.address);
}

/**
 * Validates a URL for outbound HTTP/HTTPS requests against SSRF rules.
 */
async function assertSafeTargetUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    throw new Error('Target URL is required.');
  }
  let normalized = rawUrl.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = `https://${normalized}`;
  }
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    throw new Error(`Invalid URL: "${rawUrl}".`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol "${parsed.protocol}". Only http and https are allowed.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('URLs with embedded credentials are not allowed.');
  }

  const ips = await assertHostnameResolvesPublic(parsed.hostname);
  return { url: parsed.toString(), hostname: parsed.hostname, ips };
}

module.exports = {
  isPrivateIp,
  isBlockedHostname,
  extractDomain,
  assertHostnameResolvesPublic,
  assertSafeTargetUrl
};

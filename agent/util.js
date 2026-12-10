import dns from 'node:dns/promises';
import net from 'node:net';
// Fetch + HTML-to-text utilities shared by the investigation pipeline.
const UA = 'OAuthSetupScout/1.0 (research bot; contact: take-home demo)';

// ---------------------------------------------------------------
// SSRF guard. This service fetches URLs that come out of a web search
// or straight from the request, so it must never be able to reach a
// private address, a loopback service, a cloud metadata endpoint, or a
// file:// URL, and a redirect must not carry it to another site.
// ---------------------------------------------------------------
const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.test', '.invalid', '.example'];

export function isBlockedIPv4(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = p;
  if (a === 0 || a === 10 || a === 127) return true;              // this-network, private, loopback
  if (a === 169 && b === 254) return true;                        // link-local + cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;               // private
  if (a === 192 && b === 168) return true;                        // private
  if (a === 100 && b >= 64 && b <= 127) return true;              // carrier-grade NAT
  if (a === 192 && b === 0) return true;                          // 192.0.0.0/24, 192.0.2.0/24
  if (a === 198 && (b === 18 || b === 19)) return true;           // benchmarking
  if (a === 198 && b === 51 && p[2] === 100) return true;         // TEST-NET-2
  if (a === 203 && b === 0 && p[2] === 113) return true;          // TEST-NET-3
  if (a >= 224) return true;                                      // multicast, reserved, broadcast
  return false;
}

function isBlockedIPv6(ip) {
  const s = String(ip).toLowerCase().replace(/^\[|\]$/g, '');
  if (s === '::' || s === '::1') return true;                     // unspecified, loopback
  const mapped = s.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);   // IPv4-mapped, dotted form
  if (mapped) return isBlockedIPv4(mapped[1]);
  const mappedHex = s.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/); // IPv4-mapped, hex form (how URL normalises it)
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16), lo = parseInt(mappedHex[2], 16);
    return isBlockedIPv4(`${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`);
  }
  if (/^f[cd]/.test(s)) return true;                              // unique local fc00::/7
  if (/^fe[89ab]/.test(s)) return true;                           // link local fe80::/10
  if (/^ff/.test(s)) return true;                                 // multicast
  return false;
}

export function isBlockedAddress(ip) {
  const v = net.isIP(String(ip));
  if (v === 4) return isBlockedIPv4(ip);
  if (v === 6) return isBlockedIPv6(ip);
  return true; // not an IP literal: blocked here, callers resolve names first
}

function bareHost(h) {
  return String(h || '').toLowerCase().replace(/^\[|\]$/g, '');
}

// Same site = same host, ignoring a leading www. (example.com <-> www.example.com).
function sameSite(a, b) {
  const strip = (h) => bareHost(h).replace(/^www\./, '');
  return strip(a) === strip(b);
}

export async function assertPublicHttpUrl(rawUrl) {
  let u;
  try { u = new URL(String(rawUrl)); } catch { throw new Error('blocked: invalid URL'); }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') throw new Error('blocked: only http and https URLs are allowed');
  if (u.username || u.password) throw new Error('blocked: URLs with embedded credentials are not allowed');
  const host = bareHost(u.hostname);
  if (!host) throw new Error('blocked: missing host');
  if (host === 'localhost' || BLOCKED_HOST_SUFFIXES.some((s) => host.endsWith(s))) {
    throw new Error('blocked: local hostname');
  }
  if (net.isIP(host)) {
    if (isBlockedAddress(host)) throw new Error('blocked: non-public address');
    return u;
  }
  let records;
  try { records = await dns.lookup(host, { all: true, verbatim: true }); } catch { throw new Error('blocked: host does not resolve'); }
  if (!records || !records.length) throw new Error('blocked: host does not resolve');
  for (const r of records) {
    if (isBlockedAddress(r.address)) throw new Error('blocked: host resolves to a non-public address');
  }
  return u;
}

async function readBodyCapped(res, maxBytes) {
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let size = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    size += value.length;
    if (size > maxBytes) { try { await reader.cancel(); } catch {} break; }
  }
  return Buffer.concat(chunks).toString('utf8');
}


export function withTimeout(promise, ms, label = 'op') {
  return Promise.race([
    promise,
    new Promise((_, rej) => setTimeout(() => rej(new Error(label + ' timeout')), ms)),
  ]);
}

export async function fetchPage(url, { timeoutMs = 12000, maxBytes = 400000, maxRedirects = 4 } = {}) {
  let target = String(url);
  let initialHost;
  try { initialHost = bareHost(new URL(target).hostname); } catch { throw new Error('blocked: invalid URL'); }
  for (let hop = 0; hop <= maxRedirects; hop++) {
    await assertPublicHttpUrl(target);
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetch(target, {
        signal: ctrl.signal,
        redirect: 'manual',
        headers: { 'user-agent': UA, accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.5' },
      });
      const loc = res.headers.get('location');
      if (res.status >= 300 && res.status < 400 && loc) {
        let next;
        try { next = new URL(loc, target); } catch { throw new Error('blocked: invalid redirect'); }
        if (!sameSite(initialHost, next.hostname)) throw new Error('blocked: cross-site redirect');
        target = next.toString();
        continue;
      }
      const ctype = res.headers.get('content-type') || '';
      const raw = await readBodyCapped(res, maxBytes);
      return { ok: res.ok, status: res.status, url: target, contentType: ctype, raw };
    } finally {
      clearTimeout(t);
    }
  }
  throw new Error('blocked: too many redirects');
}

export function htmlToText(html) {
  let s = html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<\/(p|div|li|h[1-6]|tr|section|article|br|table)>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
    .replace(/[ \t]+/g, ' ')
    .replace(/\n\s*\n+/g, '\n');
  return s.trim();
}

export function extractLinks(html, baseUrl) {
  const links = [];
  const re = /<a\s[^>]*href=["']([^"'#]+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html)) && links.length < 500) {
    try {
      const u = new URL(m[1], baseUrl);
      if (!u.protocol.startsWith('http')) continue;
      const text = htmlToText(m[2]).slice(0, 120);
      links.push({ url: u.origin + u.pathname, text });
    } catch {}
  }
  const seen = new Set();
  return links.filter(l => (seen.has(l.url) ? false : (seen.add(l.url), true)));
}

export function normalizeDomain(input) {
  let s = input.trim().toLowerCase();
  if (!s) return null;
  if (!/^[a-z0-9]/.test(s)) return null;
  if (s.includes('.') || s.includes('/')) {
    s = s.replace(/^https?:\/\//, '').replace(/^www\./, '').split('/')[0];
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(s) ? s : null;
  }
  return null; // plain name, no domain
}

export function slugifyName(input) {
  return input.trim().toLowerCase().replace(/[^a-z0-9]+/g, '');
}

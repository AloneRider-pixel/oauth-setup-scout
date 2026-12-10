// Run with: npm test
// Guards the SSRF protection in agent/util.js. No network is required except
// the one allow-case, which is skipped when DNS is unavailable.
import assert from 'node:assert/strict';
import { assertPublicHttpUrl, isBlockedAddress } from '../agent/util.js';

let passed = 0, failed = 0, skipped = 0;

async function rejects(url, why) {
  try {
    await assertPublicHttpUrl(url);
  } catch (e) {
    assert.match(String(e.message), /^blocked:/, `${url}: expected a "blocked:" error, got ${e.message}`);
    passed++; return;
  }
  failed++; console.error(`FAIL (${why}): ${url} was allowed`);
}

async function allows(url) {
  try {
    await assertPublicHttpUrl(url);
    passed++;
  } catch (e) {
    failed++; console.error(`FAIL (should be allowed): ${url} -> ${e.message}`);
  }
}

function blocked(ip, expected = true) {
  const got = isBlockedAddress(ip);
  if (got === expected) passed++;
  else { failed++; console.error(`FAIL: isBlockedAddress(${ip}) = ${got}, expected ${expected}`); }
}

// --- private and reserved addresses must never be fetched
for (const [url, why] of [
  ['http://127.0.0.1/', 'loopback'],
  ['http://127.0.0.1:8080/admin', 'loopback with port'],
  ['http://0.0.0.0/', 'this-network'],
  ['http://10.1.2.3/', 'private /8'],
  ['http://172.16.0.1/', 'private /12'],
  ['http://192.168.1.1/', 'private /16'],
  ['http://169.254.169.254/latest/meta-data/', 'cloud metadata'],
  ['http://100.64.0.1/', 'carrier-grade NAT'],
  ['http://[::1]/', 'IPv6 loopback'],
  ['http://[::ffff:127.0.0.1]/', 'IPv4-mapped loopback'],
  ['http://[fd00::1]/', 'IPv6 unique local'],
  ['http://[fe80::1]/', 'IPv6 link local'],
  ['http://localhost:3000/', 'localhost'],
  ['http://api.localhost/', 'localhost subdomain'],
  ['http://metadata.google.internal/', 'metadata hostname'],
  ['http://printer.local/', 'mDNS'],
  ['file:///etc/passwd', 'file scheme'],
  ['gopher://example.com/', 'gopher scheme'],
  ['ftp://example.com/x', 'ftp scheme'],
  ['http://user:pass@example.com/', 'embedded credentials'],
  ['not a url', 'unparseable'],
]) await rejects(url, why);

// --- address classifier
for (const ip of ['0.0.0.0', '10.0.0.1', '127.0.0.1', '169.254.169.254', '172.31.255.255',
                  '192.168.0.1', '100.64.0.1', '192.0.2.5', '198.18.0.1', '224.0.0.1',
                  '255.255.255.255', '::1', '::', 'fe80::1', 'fc00::1', 'ff02::1']) blocked(ip, true);
for (const ip of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:4700:4700::1111']) blocked(ip, false);

// --- a public host is allowed (skipped offline)
try {
  await allows('https://example.com/');
} catch {
  skipped++;
}

console.log(`${passed} passed, ${failed} failed, ${skipped} skipped`);
process.exit(failed ? 1 : 0);

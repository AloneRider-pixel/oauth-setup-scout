import dns from 'node:dns/promises';
import net from 'node:net';
// POST /api/generate { query } -> { guide, log }
// Self-contained serverless function (inlined from agent/ for portability).
// Full modular source lives in agent/ - keep both in sync.
// Fetch + HTML-to-text utilities shared by the investigation pipeline.
const UA = 'OAuthSetupScout/1.0 (research bot; contact: take-home demo)';

// ---------------------------------------------------------------
// SSRF guard. This service fetches URLs that come out of a web search
// or straight from the request, so it must never be able to reach a
// private address, a loopback service, a cloud metadata endpoint, or a
// file:// URL, and a redirect must not carry it to another site.
// ---------------------------------------------------------------
const BLOCKED_HOST_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.test', '.invalid', '.example'];

function isBlockedIPv4(ip) {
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

function isBlockedAddress(ip) {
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

async function assertPublicHttpUrl(rawUrl) {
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


function withTimeout(promise, ms, label = 'op') {
  return Promise.race([
    promise,
    new Promise((_, rej) => setTimeout(() => rej(new Error(label + ' timeout')), ms)),
  ]);
}

async function fetchPage(url, { timeoutMs = 12000, maxBytes = 400000, maxRedirects = 4 } = {}) {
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

function htmlToText(html) {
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

function extractLinks(html, baseUrl) {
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

function normalizeDomain(input) {
  let s = input.trim().toLowerCase();
  if (!s) return null;
  if (!/^[a-z0-9]/.test(s)) return null;
  if (s.includes('.') || s.includes('/')) {
    s = s.replace(/^https?:\/\//, '').replace(/^www\./, '').split('/')[0];
    return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(s) ? s : null;
  }
  return null; // plain name, no domain
}

function slugifyName(input) {
  return input.trim().toLowerCase().replace(/[^a-z0-9]+/g, '');
}
// Minimal Gemini REST client (no SDK). Free-tier key from env GEMINI_API_KEY.
// Model default: gemini-3.5-flash-lite - the plain 'gemini-3.5-flash' string is not a real
// model; Google resolves it to a preview flash model with a tiny free-tier quota (5 RPM /
// 20 requests-DAY, shared per project), which caused production 429s. Flash-Lite is a real
// documented model id with far more free-tier headroom (15 RPM / 500 RPD).
const MODEL = process.env.GEMINI_MODEL || 'gemini-3.5-flash-lite';

function sanitizeGeminiError(status, errText) {
  // Log only classified, non-secret diagnostics: status, quota metric/limit/model, retry hint.
  let msg = '';
  try {
    const j = JSON.parse(errText);
    const e = j.error || {};
    msg = e.status || '';
    const m = String(e.message || '');
    const q = m.match(/Quota exceeded for metric: ([^,]+), limit: ([0-9,]+)(?:, model: ([^\s,.]+))?/i);
    const r = m.match(/retry in ([0-9.]+)s/i);
    if (q) msg += (msg ? ' ' : '') + 'quota metric=' + q[1] + ' limit=' + q[2] + (q[3] ? ' model=' + q[3] : '');
    else msg += (msg ? ' ' : '') + m.slice(0, 120);
    if (r) msg += ' retryIn=' + r[1] + 's';
  } catch { msg = String(errText || '').slice(0, 120); }
  msg = msg.replace(/key=[^&\s]+/gi, 'key=[redacted]').slice(0, 200);
  return 'gemini ' + status + ': ' + msg;
}



function hasKey() {
  return Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.length > 10);
}

async function generateJSON({ system, prompt, schema, maxOutputTokens = 8192, temperature = 0.2 }) {
  const key = process.env.GEMINI_API_KEY;
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:generateContent?key=${key}`;
  const body = {
    systemInstruction: { parts: [{ text: system }] },
    contents: [{ role: 'user', parts: [{ text: prompt }] }],
    generationConfig: {
      temperature,
      maxOutputTokens,
      responseMimeType: 'application/json',
      ...(schema ? { responseSchema: schema } : {}),
    },
  };
  let res, lastErr;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (res.ok) break;
      const errText = await res.text().catch(() => '');
      lastErr = new Error(sanitizeGeminiError(res.status, errText));
      lastErr.status = res.status;
      res = null;
      if (lastErr.status === 503 || lastErr.status === 429) {
        await new Promise(r => setTimeout(r, [4000, 15000, 35000][attempt] || 35000));
        continue;
      }
      throw lastErr;
    } catch (e) {
      if (e === lastErr) throw e;
      lastErr = e;
      await new Promise(r => setTimeout(r, 1500 * (attempt + 1)));
    }
  }
  if (!res) throw lastErr;
  const data = await res.json();
  const text = data?.candidates?.[0]?.content?.parts?.map(p => p.text || '').join('') || '';
  if (!text) throw new Error('gemini empty response');
  return JSON.parse(text);
}

const GUIDE_SCHEMA = {
  type: 'OBJECT',
  properties: {
    app: { type: 'STRING' },
    domain: { type: 'STRING' },
    summary: { type: 'STRING' },
    supportsOAuth: { type: 'BOOLEAN' },
    difficulty: { type: 'OBJECT', properties: {
      score: { type: 'INTEGER' }, label: { type: 'STRING' }, rationale: { type: 'STRING' } }, required: ['score','label','rationale'] },
    timeToFirstToken: { type: 'STRING' },
    approvalWait: { type: 'OBJECT', properties: { label: { type: 'STRING' }, detail: { type: 'STRING' } }, required: ['label','detail'] },
    steps: { type: 'ARRAY', items: { type: 'OBJECT', properties: {
      title: { type: 'STRING' }, detail: { type: 'STRING' }, actor: { type: 'STRING' } }, required: ['title','detail','actor'] } },
    requirements: { type: 'ARRAY', items: { type: 'STRING' } },
    nuances: { type: 'ARRAY', items: { type: 'STRING' } },
    agentCanDo: { type: 'ARRAY', items: { type: 'STRING' } },
    humanMustDo: { type: 'ARRAY', items: { type: 'STRING' } },
    evidence: { type: 'ARRAY', items: { type: 'OBJECT', properties: {
      claim: { type: 'STRING' }, source: { type: 'STRING' }, support: { type: 'STRING' } }, required: ['claim','source','support'] } },
    uncertainties: { type: 'ARRAY', items: { type: 'STRING' } },
  },
  required: ['app','domain','summary','supportsOAuth','difficulty','timeToFirstToken','approvalWait','steps','requirements','nuances','agentCanDo','humanMustDo','evidence','uncertainties'],
};
// Investigation pipeline: given an app name or website, find its real developer/OAuth
// documentation on the live web and turn it into a structured, cited setup guide.
// Every claim in the output is tied to a fetched URL or explicitly marked uncertain.

const DOC_HINT = /(oauth|openid|authorization|authentication|developer|docs|api[-./ ]|app review|marketplace|verification|consent)/i;
const OAUTH_HINT = /(oauth|openid|authorization|scopes|consent|redirect|callback|client[_ ]?id|app review|verification|marketplace|partner)/i;

const CANDIDATE_PATHS = ['/developers', '/developer', '/docs', '/docs/developers', '/developers/docs', '/dev', '/api', '/api-docs', '/platform', '/build'];
const CANDIDATE_SUBDOMAINS = ['developer', 'developers', 'docs'];

async function tryFetch(url, log, why) {
  try {
    const page = await withTimeout(fetchPage(url), 10000, 'fetch');
    log({ step: 'fetch', url: page.url, status: page.status, why });
    if (page.ok && (page.contentType.includes('html') || page.contentType.includes('json') || page.contentType.includes('text'))) {
      return page;
    }
  } catch (e) {
    log({ step: 'fetch', url, error: String(e.message || e).slice(0, 120), why });
  }
  return null;
}

async function resolveDomain(query, log, useLLM) {
  const direct = normalizeDomain(query);
  if (direct) return { domain: direct, how: 'input was a website/domain' };
  const slug = slugifyName(query);
  if (!slug) throw new Error('Could not understand the app name. Try its website instead.');

  if (useLLM) {
    try {
      const r = await generateJSON({
        system: 'You map product/company names to their official website domain. Reply JSON only.',
        prompt: `What is the official primary domain of the product or company named "${query}"? If unsure, say null. JSON: {"domain": string|null, "confidence": "high"|"low"}`,
        schema: { type: 'OBJECT', properties: { domain: { type: 'STRING', nullable: true }, confidence: { type: 'STRING' } } },
        maxOutputTokens: 2000,
      });
      if (r.domain) {
        const d = normalizeDomain(r.domain);
        if (d) {
          const check = await tryFetch('https://' + d, log, 'verify LLM-suggested domain');
          if (check) return { domain: d, how: 'LLM suggested, verified by fetching the site' };
        }
      }
    } catch (e) {
      log({ step: 'resolve', error: 'LLM domain resolution failed: ' + String(e.message || e).slice(0, 120) });
    }
  }
  // DuckDuckGo instant answer (no key needed)
  try {
    const ddg = await withTimeout(fetch(`https://api.duckduckgo.com/?q=${encodeURIComponent(query + ' official site')}&format=json&no_html=1`).then(r => r.json()), 8000, 'ddg');
    const cand = normalizeDomain(ddg.AbstractURL || ddg?.Results?.[0]?.FirstURL || '');
    if (cand) {
      const check = await tryFetch('https://' + cand, log, 'verify search-suggested domain');
      if (check) return { domain: cand, how: 'search suggestion, verified by fetching the site' };
    }
  } catch {}
  // Last resort: common TLD guesses
  for (const tld of ['.com', '.io', '.dev', '.ai', '.co', '.app']) {
    const d = slug + tld;
    const check = await tryFetch('https://' + d, log, 'TLD guess');
    if (check) {
      const title = (check.raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i) || [, ''])[1].toLowerCase();
      if (title.includes(slug) || check.raw.toLowerCase().includes(slug)) {
        return { domain: d, how: 'guessed domain ' + d + ' and verified it mentions the name' };
      }
    }
  }
  throw new Error(`Could not find an official website for "${query}". Try submitting its URL instead.`);
}

async function collectEvidence(domain, log) {
  const evidence = [];
  const seen = new Set();
  const addPage = async (url, why, depth = 0) => {
    const key = url.replace(/\/$/, '');
    if (seen.has(key) || evidence.length >= 8) return null;
    seen.add(key);
    const page = await tryFetch(url, log, why);
    if (!page) return null;
    const text = htmlToText(page.raw).slice(0, 6000);
    evidence.push({ url: page.url, why, text, html: depth === 0 ? page.raw : null });
    return evidence[evidence.length - 1];
  };

  const home = await addPage('https://' + domain, 'app homepage');
  // Probe well-known developer/doc locations
  const probes = [];
  for (const sub of CANDIDATE_SUBDOMAINS) probes.push(`https://${sub}.${domain}`);
  for (const p of CANDIDATE_PATHS) probes.push(`https://${domain}${p}`);
  const linkPool = [];
  if (home) {
    for (const l of extractLinks(home.html || '', home.url)) {
      if (DOC_HINT.test(l.url) || DOC_HINT.test(l.text)) linkPool.push(l);
    }
  }
  // Fetch probes; stop early once we have enough oauth-flavored material
  for (const u of probes) {
    if (evidence.filter(e => OAUTH_HINT.test(e.text)).length >= 3) break;
    await addPage(u, 'well-known developer/docs location');
  }
  // Follow the most promising doc links (from homepage and any hub pages)
  const scored = linkPool
    .map(l => ({ ...l, s: (OAUTH_HINT.test(l.url) ? 2 : 0) + (OAUTH_HINT.test(l.text) ? 2 : 0) + (DOC_HINT.test(l.url + l.text) ? 1 : 0) }))
    .sort((a, b) => b.s - a.s);
  for (const l of scored.slice(0, 5)) {
    if (evidence.length >= 8) break;
    await addPage(l.url, 'doc link from site: ' + (l.text || l.url).slice(0, 60));
  }
  // If nothing OAuth-flavored found yet, dig one level into a docs hub's links
  if (!evidence.some(e => /oauth/i.test(e.text))) {
    const hub = evidence.find(e => e.html);
    const hubLinks = hub ? extractLinks(hub.html, hub.url).filter(l => OAUTH_HINT.test(l.url) || OAUTH_HINT.test(l.text)) : [];
    for (const l of hubLinks.slice(0, 3)) {
      if (evidence.length >= 8) break;
      await addPage(l.url, 'oauth link inside docs hub');
    }
  }
  return evidence.map(({ url, why, text }) => ({ url, why, text }));
}

// ---------- Fallback synthesis (no LLM): deterministic, doc-assisted ----------
function fallbackSynthesis(query, domain, evidence, log) {
  const blob = evidence.map(e => e.text).join('\n').toLowerCase();
  const hasOAuth = /oauth|openid connect/.test(blob);
  const mentionsReview = /(app review|marketplace review|verification process|partner program|submit for (review|verification)|approval process)/.test(blob);
  const timeHints = [...new Set((blob.match(/\b\d+\s*(business days?|weeks?|months?|hours?)\b/g) || []))].slice(0, 6);
  const consoleUrl = evidence.map(e => e.url).find(u => /(console|dashboard|developer|portal|apps)/i.test(u)) || null;
  const oauthPage = evidence.map(e => e.url).find(u => /oauth|auth/i.test(u)) || (evidence[0] && evidence[0].url) || null;

  const evidenceRows = [];
  if (hasOAuth && oauthPage) evidenceRows.push({ claim: 'The provider documents an OAuth 2.0 / OpenID Connect flow.', source: oauthPage, support: 'official-docs' });
  if (mentionsReview) evidenceRows.push({ claim: 'The documentation mentions a review, verification, or approval process that may apply before broad distribution.', source: oauthPage || (evidence[0] || {}).url, support: 'official-docs' });
  if (timeHints.length) evidenceRows.push({ claim: 'Time-related phrases found in the docs: ' + timeHints.join(', ') + ' (context not verified).', source: oauthPage || (evidence[0] || {}).url, support: 'official-docs' });
  if (!evidenceRows.length) evidenceRows.push({ claim: 'No OAuth-specific documentation could be located automatically.', source: 'https://' + domain, support: 'uncertain' });

  return {
    app: query, domain,
    summary: `Automatically assembled starter guide for ${query}. Generated without an LLM (doc-assisted mode): it reports what the crawler found in the provider's own pages, and leaves judgments to you. Verify each step before relying on it.`,
    supportsOAuth: hasOAuth,
    difficulty: { score: hasOAuth ? 3 : 4, label: 'Unrated - needs human judgment', rationale: 'Doc-assisted mode does not rate difficulty. Read the evidence below and the linked pages.' },
    timeToFirstToken: 'Unknown from automated scan - look for a "register app" or "console" page in the sources.',
    approvalWait: { label: mentionsReview ? 'Review/approval mentioned in docs' : 'No approval step found in scan', detail: mentionsReview ? 'The docs mention review/verification; the exact trigger and wait were not extracted in this mode.' : 'That does not prove none exists - check the linked docs manually.' },
    steps: [
      { title: 'Open the developer documentation', detail: (oauthPage || ('https://' + domain)) + ' - start here; look for "create app", "register application", or "OAuth".', actor: 'both' },
      { title: 'Create the OAuth app in the provider console', detail: (consoleUrl ? 'Candidate console/developer page: ' + consoleUrl + '. ' : '') + 'Typically done by a human in the provider\'s web console because it needs an account and consent; some providers offer programmatic app registration - check the linked docs before assuming.', actor: 'human' },
      { title: 'Configure redirect URI and scopes', detail: 'Request the narrowest scopes that cover your use case.', actor: 'both' },
      { title: 'Check review/verification requirements before launch', detail: mentionsReview ? 'Docs mention a review or verification step - read the linked evidence and plan for the wait.' : 'No review requirement surfaced in the automated scan; verify before assuming none.', actor: 'human' },
    ],
    requirements: ['A provider developer account (usually registered by a human; a few providers allow API-driven registration).', 'A public HTTPS redirect/callback URL for your app.'],
    nuances: ['This guide was assembled by a crawler + heuristics, not an LLM: treat it as a map to the real docs, not as finished analysis.'],
    agentCanDo: ['Find and read the provider\'s developer/OAuth docs (done - see investigated URLs).', 'Draft the redirect URLs, scope list, and registration field values for you to paste.'],
    humanMustDo: ['Create the developer account and accept provider terms (typical, not universal - verify against the linked docs).', 'Hold the client secret; whoever registers the app owns it.', 'Submit any verification/review materials and answer the provider\'s questions (only where the provider requires review - see the evidence for whether this provider does).'],
    evidence: evidenceRows,
    uncertainties: ['Difficulty rating and exact approval wait were not determined in doc-assisted mode.', 'Some fetched pages may be login-gated or JS-rendered; the crawler only sees public HTML.'],
  };
}

// ---------- LLM synthesis ----------
async function llmSynthesis(query, domain, evidence, log) {
  const pack = (ev) => ev.map(e => `SOURCE: ${e.url}\n${e.text.slice(0, 3500)}`).join('\n\n=====\n\n').slice(0, 24000);

  // Round 2: let the agent choose up to 3 more pages worth reading
  try {
    const more = await generateJSON({
      system: 'You are investigating how a developer creates and gets approval for an OAuth app at a specific provider. You may request up to 3 more URLs to read. Reply JSON only.',
      prompt: `App under investigation: ${query} (${domain}).\n\nEvidence already collected:\n${evidence.map(e => 'SOURCE: ' + e.url + '\n' + e.text.slice(0, 1200)).join('\n\n')}\n\nIf a crucial page is missing (OAuth setup, app registration, app review/verification policy, marketplace listing rules), list up to 3 exact URLs to fetch. Prefer URLs you saw in the evidence. JSON: {"urls": [{"url": string, "why": string}]}`,
      schema: { type: 'OBJECT', properties: { urls: { type: 'ARRAY', items: { type: 'OBJECT', properties: { url: { type: 'STRING' }, why: { type: 'STRING' } }, required: ['url','why'] } } }, required: ['urls'] },
      maxOutputTokens: 1500,
    });
    for (const u of (more.urls || []).slice(0, 3)) {
      try {
        const parsed = new URL(u.url);
        if (!parsed.protocol.startsWith('http')) continue;
        const page = await tryFetch(parsed.href, log, 'LLM-requested: ' + (u.why || '').slice(0, 80));
        if (page) evidence.push({ url: page.url, why: 'LLM-requested: ' + (u.why || '').slice(0, 80), text: htmlToText(page.raw).slice(0, 6000) });
      } catch {}
    }
  } catch (e) {
    log({ step: 'llm-round2', error: String(e.message || e).slice(0, 150) });
  }

  const system = `You are an OAuth integration investigator. You produce a practical setup guide for a developer who needs to create an OAuth app with a provider so their own product's users can connect that provider. Rules:
- Use ONLY the supplied evidence for factual claims. Every factual claim in "evidence" must cite one of the supplied source URLs.
- "support" is one of: official-docs (from the provider's own pages), community (third-party), uncertain (your inference - say so in the claim).
- Rate difficulty 1-5 for a typical developer getting from zero to a working OAuth app IN PRODUCTION for their users (1 = register and go, 5 = gated partner program or mandatory paid audit).
- steps.actor is one of: agent, human, both. "agent" = an AI agent with web access can do it without an account; "human" = needs an account, consent, payment, legal, or provider communication.
- Be concrete: name the console page, the scope choices, the review trigger, the wait.
- If the provider does not support third-party OAuth apps at all, set supportsOAuth=false and explain in summary.`;
  const guide = await generateJSON({
    system,
    prompt: `App under investigation: ${query} (${domain}).\n\nEvidence collected from the live web:\n${pack(evidence)}\n\nProduce the guide JSON.`,
    schema: GUIDE_SCHEMA,
    maxOutputTokens: 6000,
  });
  return guide;
}

async function investigate(query, onLog = () => {}) {
  const log = [];
  const push = (e) => { log.push(e); onLog(e); };
  const useLLM = hasKey();
  push({ step: 'start', query, mode: useLLM ? 'llm-agent' : 'doc-assisted' });

  const { domain, how } = await resolveDomain(query, push, useLLM);
  push({ step: 'resolved', domain, how });

  let evidence = await collectEvidence(domain, push);
  if (!evidence.length) throw new Error(`Found ${domain} but could not read any developer documentation pages.`);

  let guide;
  if (useLLM) {
    try {
      guide = await llmSynthesis(query, domain, evidence, push);
    } catch (e) {
      push({ step: 'llm-failed', error: String(e.message || e).slice(0, 200), fallback: 'doc-assisted' });
      guide = fallbackSynthesis(query, domain, evidence, push);
      guide.mode = 'doc-assisted';
    }
  } else {
    guide = fallbackSynthesis(query, domain, evidence, push);
  }

  guide.app = guide.app || query;
  guide.domain = domain;
  guide.generatedAt = new Date().toISOString();
  guide.mode = guide.mode || (useLLM ? 'llm-agent' : 'doc-assisted');
  guide.investigated = evidence.map(e => e.url);
  guide.resolution = how;
  return { guide, log };
}


// --- Usage caps (demo protection; keeps the free-tier key within its approved scope) ---
// Best-effort: in-memory on serverless, so it resets on cold starts. The hard guarantee
// is that the key belongs to a project with no billing account - overage is a 429, never a charge.
const CAPS = { llmPerDay: 40, perIpPerHour: 6 };
const state = globalThis.__oss_caps || (globalThis.__oss_caps = { day: '', llmCount: 0, ips: new Map() });
function today() { return new Date().toISOString().slice(0, 10); }
function checkCaps(ip, llmMode) {
  if (state.day !== today()) { state.day = today(); state.llmCount = 0; state.ips = new Map(); }
  const now = Date.now();
  const rec = state.ips.get(ip) || [];
  const recent = rec.filter(t => now - t < 3600e3);
  if (recent.length >= CAPS.perIpPerHour) return 'Hourly limit reached for this demo (6 generations/hour). Try a library guide, or come back later.';
  if (llmMode && state.llmCount >= CAPS.llmPerDay) return 'Daily demo limit reached (40 AI generations/day). The guide library still works, and doc-assisted mode resumes tomorrow.';
  recent.push(now);
  state.ips.set(ip, recent);
  if (llmMode) state.llmCount++;
  return null;
}

export default async function handler(req, res) {
  if (req.method !== 'POST') { res.status(405).json({ error: 'POST only', model: MODEL }); return; }
  let body = req.body;
  if (typeof body === 'string') { try { body = JSON.parse(body || '{}'); } catch { body = {}; } }
  const query = (body && body.query || '').toString().trim().slice(0, 200);
  if (!query) { res.status(400).json({ error: 'Missing query: an app name or website.' }); return; }
  const ip = (req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown').toString().split(',')[0].trim();
  const blocked = checkCaps(ip, hasKey());
  if (blocked) { res.status(429).json({ error: blocked }); return; }
  try {
    const { guide, log } = await investigate(query);
    res.status(200).json({ guide, log });
  } catch (e) {
    res.status(422).json({ error: String(e.message || e).slice(0, 300) });
  }
}

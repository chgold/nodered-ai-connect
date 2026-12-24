'use strict';
/**
 * Node-RED upstream client (Node-RED 4.x admin HTTP API). READ ONLY by construction, in three layers:
 *   1. the sidecar logs in (POST /auth/token, password grant) and ALWAYS asks for scope `read`, even when the configured user is an administrator: Node-RED then issues a read-scope token (verified live:
 *      the same admin password with scope `read` gets 401 on every write route, scope `*` gets 404 on a delete of a flow that does not exist);
 *   2. it verifies that: before the first tool call and every 60 s it sends ONE harmless probe, `DELETE /flow/<id that cannot exist>`. A read-scope token answers 401 / 403; anything else (404 = the delete was allowed to run,
 *      2xx) means the token can write and EVERY tool refuses with `unsafe_credential` (fail closed). If the operator did not configure a login at all (adminAuth off, the API is open) there is no scope to ask for:
 *      the probe is skipped and the sidecar is read-only only by its own allow-list (said in getMyProfile);
 *   3. the client can send nothing but GET to a fixed allow-list of 9 read shapes, plus the login POST and that one probe. No tool takes a URL.
 * The credentials (NODERED_USERNAME / NODERED_PASSWORD) and the token live in memory only and are never returned, logged or put into an error message.
 *
 * ENV (operator only, never taken from a tool call):
 *   NODERED_URL                  base URL, e.g. http://127.0.0.1:1880 (http or https; no credentials in the URL)
 *   NODERED_USERNAME / NODERED_PASSWORD   the service login (a user with permissions `read` is enough; the token is read-scope anyway). Empty = Node-RED has no adminAuth
 *   NODERED_HIDDEN_FLOWS         comma separated flow tab / subflow ids or labels (a trailing * = prefix): the tab and everything in it is invisible
 *   NODERED_HIDDEN_NODES         comma separated node ids (config nodes or single nodes) that are invisible
 *   NODERED_SHOW_CODE (0)        1 = function / template code is returned (secrets redacted, quoted token-like literals blanked, cut); default 0 = length only (code often holds hard-coded keys)
 *   NODERED_MAX_ENTRIES (200) - NODERED_MAX_CODE_CHARS (4000) - NODERED_MAX_BYTES (200000) - NODERED_TIMEOUT_SECONDS (15)
 *   NODERED_REDACT_EMAILS (1) - NODERED_REDACT_IPS (1) - NODERED_REDACT_PATTERNS (JSON array of regular expressions)
 * Never requested: /credentials, /context values, /flows POST/PUT, /nodes POST/PUT/DELETE, /flow POST/PUT, /library, /projects, /auth/revoke, the debug and comms websockets, httpNode routes.
 * ISOLATION (verified live): Node-RED has users and permissions (`read` / `*`) but NO per-flow access control: whoever reads sees every tab. The hide-list is the only per-flow guard. The credentials of config nodes (broker
 * user / password) are never in GET /flows (verified), but function code, URLs with query strings, descriptions and context values are free text and DO hold secrets: they pass redaction, URLs lose their query string.
 */
const fetch = require('node-fetch');
const { makeRedactor } = require('./redact');

const MAX_BYTES = 8 * 1024 * 1024;
const fail = (message, code, statusCode) => Object.assign(new Error(message), { code, statusCode });
const bad = (m) => fail(m, 'validation_error', 422);
const notFound = () => fail('Not found', 'not_found', 404);

const v = {
  id(val, k = 'id') { if (typeof val !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$/.test(val)) throw bad(`${k} must be a Node-RED id of 1 to 64 characters (letters, digits, dot, dash, underscore, colon)`); return val; },
  module(val, k = 'module') { if (typeof val !== 'string' || !/^(?:@[a-z0-9][a-z0-9._-]{0,60}\/)?[a-z0-9][a-z0-9._-]{0,80}$/i.test(val) || val.includes('..')) throw bad(`${k} must be an npm module name such as node-red or node-red-contrib-xyz`); return val; },
  int(val, k, min, max) { const n = typeof val === 'string' && /^-?\d{1,9}$/.test(val) ? Number(val) : val; if (!Number.isInteger(n) || n < min || n > max) throw bad(`${k} must be an integer ${min}..${max}`); return n; },
  oneOf(val, k, list) { if (typeof val !== 'string' || !list.includes(val)) throw bad(`${k} must be one of: ${list.join(', ')}`); return val; },
  bool(val, k) { if (typeof val === 'boolean') return val; if (val === 'true' || val === 'false') return val === 'true'; throw bad(`${k} must be true or false`); },
  text(val, k, min, max) { if (typeof val !== 'string' || val.length < min || val.length > max) throw bad(`${k} must be a string of ${min} to ${max} characters`); if (/[\x00-\x1f\x7f]/.test(val)) throw bad(`${k} contains control characters`); return val; }, // eslint-disable-line no-control-regex
};

/** the ONLY request shapes this client can send */
const ALLOWED = new Set(['GET /auth/login', 'GET /settings', 'GET /flows', 'GET /flows/state', 'GET /nodes', 'GET /nodes/:module', 'GET /context/global', 'GET /context/flow/:id', 'GET /diagnostics', 'POST /auth/token', 'DELETE /flow/:id']);
const csv = (x) => String(x || '').split(',').map((s) => s.trim()).filter(Boolean);
const num = (x, def, min, max) => { const n = Number(x); return Number.isFinite(n) && n >= min && n <= max ? n : def; };
const flag = (x, def) => (x === undefined || x === '' ? def : !/^(0|false|no|off)$/i.test(String(x)));
const nameMatcher = (list) => { const exact = new Set(); const pre = []; for (const x of list) { const l = x.toLowerCase(); if (l.endsWith('*')) pre.push(l.slice(0, -1)); else exact.add(l); } return (...names) => names.some((n) => { const l = String(n === undefined || n === null ? '' : n).toLowerCase(); return l !== '' && (exact.has(l) || pre.some((p) => l.startsWith(p))); }); };

function config(env) {
  let patterns = []; try { const p = JSON.parse(env.NODERED_REDACT_PATTERNS || '[]'); if (Array.isArray(p)) patterns = p.slice(0, 20); } catch (_e) { patterns = []; }
  const red = makeRedactor({ emails: flag(env.NODERED_REDACT_EMAILS, true), ips: flag(env.NODERED_REDACT_IPS, true), patterns });
  const hf = csv(env.NODERED_HIDDEN_FLOWS); const hn = csv(env.NODERED_HIDDEN_NODES);
  return {
    base: String(env.NODERED_URL || '').replace(/\/+$/, ''), user: env.NODERED_USERNAME || '', pass: env.NODERED_PASSWORD || '',
    hiddenFlows: hf, hiddenNodes: hn, hideFlow: nameMatcher(hf), hideNode: nameMatcher(hn),
    showCode: flag(env.NODERED_SHOW_CODE, false),
    maxEntries: num(env.NODERED_MAX_ENTRIES, 200, 1, 1000), maxCodeChars: num(env.NODERED_MAX_CODE_CHARS, 4000, 100, 100000), maxBytes: num(env.NODERED_MAX_BYTES, 200000, 1000, 2000000), timeoutSec: num(env.NODERED_TIMEOUT_SECONDS, 15, 1, 60),
    redactor: red, redact: red.redact,
  };
}
const clip = (s, n) => { const t = String(s === undefined || s === null ? '' : s); return t.length > n ? t.slice(0, n) + '...' : t; };
const arr = (x) => (Array.isArray(x) ? x : []);

function createClient(env = process.env) {
  const cfg = () => config(env);
  let auth = { token: null, until: 0 };
  let safe = { at: 0, result: null, pending: null };
  /** one request. shape is an allow-listed "METHOD /path"; seg = {module, id}. 404 / 401 / 403 are returned as {status}; every other failure is thrown with a clean message. */
  async function req(shape, seg = {}, opt = {}) {
    if (!ALLOWED.has(shape)) throw fail('internal: request is not on the allow-list', 'internal_error', 500);
    const c = cfg();
    if (!c.base) throw fail('NODERED_URL is not configured', 'config_error', 500);
    let baseUrl; try { baseUrl = new URL(c.base); } catch (_e) { throw fail('NODERED_URL is not a valid URL', 'config_error', 500); }
    if (!/^https?:$/.test(baseUrl.protocol) || baseUrl.username || baseUrl.password || baseUrl.search || baseUrl.hash) throw fail('NODERED_URL must be a plain http(s) URL without credentials', 'config_error', 500);
    const [method, tpl] = shape.split(' ');
    const p = tpl.replace(':module', seg.module === undefined ? '' : String(seg.module).split('/').map(encodeURIComponent).join('/')).replace(':id', seg.id === undefined ? '' : encodeURIComponent(seg.id));
    const expected = baseUrl.pathname.replace(/\/+$/, '') + p;
    const url = `${c.base}${p}`;
    const parsed = new URL(url);
    if (decodeURIComponent(parsed.pathname) !== decodeURIComponent(expected) || parsed.origin !== baseUrl.origin) throw bad('refused: the request path would leave the intended API endpoint');
    const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), c.timeoutSec * 1000);
    const headers = { Accept: 'application/json' };
    if (opt.bearer) headers.Authorization = `Bearer ${opt.bearer}`;
    if (opt.apiV2) headers['Node-RED-API-Version'] = 'v2';
    let body;
    if (opt.form) { headers['Content-Type'] = 'application/x-www-form-urlencoded'; body = new URLSearchParams(opt.form).toString(); }
    let res;
    try { res = await fetch(url, { method, redirect: 'manual', signal: ctl.signal, headers, body }); } catch (e) { clearTimeout(timer); throw fail(`Node-RED is not reachable: ${e.name === 'AbortError' ? 'timeout' : 'connection failed'}`, 'upstream_unreachable', 502); }
    try {
      if ([301, 302, 303, 307, 308].includes(res.status)) throw fail(`Node-RED answered a redirect (${res.status})`, 'nodered_error', 502);
      const chunks = []; let n = 0; let over = false;
      await new Promise((resolve, reject) => {
        res.body.on('data', (d) => { if (over) return; if (n + d.length > MAX_BYTES) { over = true; res.body.destroy(); reject(fail(`Node-RED answer is larger than ${MAX_BYTES} bytes`, 'too_large', 413)); return; } n += d.length; chunks.push(d); });
        res.body.on('end', resolve); res.body.on('close', resolve); res.body.on('error', (e) => (over ? resolve() : reject(e)));
      });
      const text = Buffer.concat(chunks).toString('utf8');
      let json = null; try { json = text ? JSON.parse(text) : null; } catch (_e) { json = null; }
      if ([401, 403, 404].includes(res.status)) return { status: res.status, json };
      if (res.status === 429) throw fail('Node-RED is rate limiting this client (429)', 'upstream_rate_limited', 429);
      if (res.status === 400) throw bad('Node-RED refused the request (bad parameters)');
      if (res.status === 504 || res.status === 408) throw fail('Node-RED took too long (timeout)', 'query_timeout', 504);
      if (!res.ok) throw fail(`Node-RED answered HTTP ${res.status}`, 'nodered_error', 502);
      return { status: res.status, json, text };
    } catch (e) { if (e.code) throw e; throw fail('Node-RED answer could not be read', 'nodered_error', 502); } finally { clearTimeout(timer); }
  }
  async function login(force) {
    const c = cfg();
    if (!c.user) return null;
    if (!force && auth.token && Date.now() < auth.until) return auth.token;
    const r = await req('POST /auth/token', {}, { form: { client_id: 'node-red-admin', grant_type: 'password', scope: 'read', username: c.user, password: c.pass } });
    if (r.status !== 200 || !r.json || !r.json.access_token) throw fail('Node-RED refused the service login (check NODERED_USERNAME / NODERED_PASSWORD)', 'upstream_auth_error', 502);
    auth = { token: r.json.access_token, until: Date.now() + Math.max(60, Number(r.json.expires_in) || 3600) * 1000 - 60000 };
    return auth.token;
  }
  /** an authenticated GET: logs in on demand and once more when the token was refused */
  async function get(shape, seg, opt = {}) {
    if (!shape.startsWith('GET ')) throw fail('internal: not a read', 'internal_error', 500);
    let tok = await login(false);
    let r = await req(shape, seg, { ...opt, bearer: tok });
    if (r.status === 401 && cfg().user) { tok = await login(true); r = await req(shape, seg, { ...opt, bearer: tok }); }
    if (r.status === 401 || r.status === 403) throw fail('Node-RED refused the service account (401): the user needs at least permission read', 'upstream_auth_error', 502);
    return r;
  }
  // ---- read-only guarantee (fail closed) ----
  async function verify(force) {
    if (!force && safe.result && Date.now() - safe.at < 60000) return safe.result;
    if (safe.pending) return safe.pending;
    safe.pending = (async () => {
      const res = { read_only: false, mode: 'login', reasons: [], permissions: null };
      try {
        const c = cfg();
        const a = await req('GET /auth/login');
        const open = a.status === 200 && (!a.json || !a.json.type);
        if (!c.user) {
          if (open) { res.mode = 'open'; res.read_only = true; res.note = 'Node-RED has no adminAuth: the API is open. This sidecar is read-only only through its own GET-only allow-list'; }
          else res.reasons.push('Node-RED needs a login but NODERED_USERNAME is not set');
        } else if (open) { res.mode = 'open'; res.read_only = true; res.note = 'Node-RED has no adminAuth although a login is configured: the API is open'; }
        else {
          const tok = await login(true);
          const s = await req('GET /settings', {}, { bearer: tok });
          res.permissions = (s.json && s.json.user && s.json.user.permissions) || null;
          if (res.permissions !== null && String(res.permissions) !== 'read' && !(Array.isArray(res.permissions) && res.permissions.every((x) => x === 'read'))) res.reasons.push(`the token has permissions ${clip(JSON.stringify(res.permissions), 40)}, not read`);
          const probe = await req('DELETE /flow/:id', { id: `qa-probe-${require('crypto').randomBytes(8).toString('hex')}` }, { bearer: tok });
          if (![401, 403].includes(probe.status)) res.reasons.push(`the write probe was not refused (answer ${probe.status})`);
          res.read_only = res.reasons.length === 0;
        }
      } catch (e) { res.reasons.push(e.code === 'upstream_unreachable' ? 'Node-RED is not reachable' : `the read-only check could not be completed (${e.code || 'error'})`); res.read_only = false; }
      safe = { at: Date.now(), result: res, pending: null };
      return res;
    })();
    return safe.pending;
  }
  async function requireReadOnly() { const r = await verify(false); if (!r.read_only) throw fail(`Refused: the Node-RED service account is not verified read-only (${r.reasons.join('; ')}).`, 'unsafe_credential', 503); return r; }
  return { cfg, get, verify, requireReadOnly, redact: (t) => cfg().redact(t) };
}

module.exports = { createClient, v, fail, bad, notFound, clip, arr, ALLOWED, config };

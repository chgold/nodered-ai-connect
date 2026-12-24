'use strict';
// node --test test/  - unit tests against a fake Node-RED (no network). Live run: /workspace/platforms/sidecar-instances/qa/plans/nodered.js
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const kit = require('../src/lib/servio-sidecar-kit');
const { createApp } = require('../src/index');
const { ALLOWED, config, v } = require('../src/services/noderedApi');
const { tools } = require('../src/tools');
const { testUsers, listen, token, call } = require('./helpers');

const seen = []; const PASS = 'svc-PASSWORD-QQQ-1234'; const TOK = 'nr-token-ZZZ-SECRET-9876';
let mode = { perms: 'read', canWrite: false, open: false };
const FLOWS = [
  { id: 't1', type: 'tab', label: 'Public API', disabled: false, info: 'owner ops@example.test' }, { id: 't2', type: 'tab', label: 'HR private', disabled: false, info: 'SECRET-HR-TAB' }, { id: 'sf1', type: 'subflow', name: 'Fmt', in: [{}], out: [{}] }, { id: 'sf2', type: 'subflow', name: 'HR-sub' },
  { id: 'cfgA', type: 'mqtt-broker', name: 'Public broker', broker: '10.0.0.5', port: '1883', usetls: false }, { id: 'cfgH', type: 'mqtt-broker', name: 'HR broker', broker: 'hr.internal', port: '8883' },
  { id: 'n1', type: 'http in', z: 't1', name: 'hello', url: '/pub/hello', method: 'get', wires: [['n2']] },
  { id: 'n2', type: 'function', z: 't1', name: 'Greeting', func: "// mail jane@example.test\nconst key = 'FAKE-META-TOKEN-abcDEF123456';\nconst api_key = 'plain';\nreturn msg;", wires: [['n3']], x: 1, y: 2 },
  { id: 'n3', type: 'http request', z: 't1', name: 'Weather', method: 'GET', url: 'https://api.example.test/v1/w?apikey=URLKEY12345&x=1', password: 'topsecretpw', wires: [[]] },
  { id: 'n4', type: 'mqtt in', z: 't1', name: 'temp', topic: 'a/b', broker: 'cfgA', wires: [[]] }, { id: 'n5', type: 'mqtt out', z: 't1', name: 'to hr', topic: 'hr/x', broker: 'cfgH', wires: [] },
  { id: 'n6', type: 'link out', z: 't1', name: 'lo', links: ['h3', 'n7'], wires: [] }, { id: 'n7', type: 'link in', z: 't1', name: 'li', links: ['n6'], wires: [[]] }, { id: 'n8', type: 'function', z: 't1', name: 'off', func: 'return msg;', d: true, wires: [[]] },
  { id: 'n9', type: 'subflow:sf1', z: 't1', name: 'inst', wires: [[]] }, { id: 'g1', type: 'group', z: 't1', name: 'grp', nodes: ['n1'] },
  { id: 'h1', type: 'http in', z: 't2', name: 'payroll', url: '/hr/payroll', method: 'post', wires: [[]] }, { id: 'h2', type: 'function', z: 't2', name: 'calc', func: "const pw = 'SECRET-PAYROLL-FUNC';", wires: [[]] }, { id: 'h3', type: 'link in', z: 't2', name: 'hrli', links: ['n6'], wires: [[]] },
  { id: 'hidn', type: 'function', z: 't1', name: 'single hidden node', func: 'return msg;', wires: [[]] },
];
function upstream() {
  const srv = http.createServer((req, res) => {
    let raw = ''; req.on('data', (d) => { raw += d; });
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, auth: req.headers.authorization, body: raw });
      const u = new URL(req.url, 'http://x'); const p = u.pathname; const send = (st, body, text) => { res.writeHead(st, { 'content-type': text ? 'text/plain' : 'application/json' }); res.end(text ? body : JSON.stringify(body)); };
      if (p === '/auth/login') return send(200, mode.open ? {} : { type: 'credentials', prompts: [] });
      if (req.method === 'POST' && p === '/auth/token') { const f = new URLSearchParams(raw); if (f.get('password') !== PASS || f.get('scope') !== 'read') return send(403, { error: 'invalid_grant' }); return send(200, { access_token: TOK, expires_in: 604800, token_type: 'Bearer' }); }
      if (!mode.open && req.headers.authorization !== `Bearer ${TOK}`) return send(401, 'Unauthorized', true);
      if (req.method === 'DELETE' && p.startsWith('/flow/')) return mode.canWrite ? send(404, { code: 'not_found' }) : send(401, 'Unauthorized', true);
      if (req.method !== 'GET') return send(405, 'no', true);
      if (p === '/settings') return send(200, { httpNodeRoot: '/', version: '4.1.20', user: { username: 'reader', permissions: mode.perms }, userDir: '/secret/path' });
      if (p === '/flows') return send(200, { rev: 'abc', flows: FLOWS });
      if (p === '/flows/state') return send(200, { state: 'start' });
      if (p === '/nodes') return send(200, [{ id: 'node-red/inject', name: 'inject', types: ['inject'], enabled: true, module: 'node-red', version: '4.1.20', user: false, file: '/srv/x.js' }, { id: 'node-red-contrib-x/x', name: 'x', types: ['x1', 'x2'], enabled: false, module: 'node-red-contrib-x', version: '1.0.0', user: true, err: 'Error: cannot find /srv/secret/x' }]);
      if (p === '/nodes/node-red') return send(200, { name: 'node-red', version: '4.1.20', nodes: [{ id: 'node-red/inject', name: 'inject', types: ['inject'], enabled: true, file: '/srv/x.js' }, { id: 'node-red/bad', name: 'bad', types: [], enabled: false, err: 'Error at /srv/secret' }] });
      if (p.startsWith('/nodes/')) return send(404, { code: 'not_found' });
      if (p === '/context/global') return send(200, { default: { siteName: { msg: 'QA', format: 'string[2]' }, apiToken: { msg: 'CTX-SECRET-VALUE-1', format: 'string[18]' } } });
      if (p === '/context/flow/t1') return send(200, { default: { counter: { msg: '7', format: 'number' } } });
      if (p === '/diagnostics') return send(200, { runtime: { version: '4.1.20', isStarted: true, flows: { state: 'start' }, settings: { adminAuth: 'SET', httpNodeAuth: 'UNSET', disableEditor: true, userDir: 'SET', contextStorage: { default: { module: 'memory' } } } }, nodejs: { version: 'v20', memoryUsage: { rss: 104857600, heapUsed: 52428800 } }, os: { type: 'Linux', arch: 'x64', containerised: true, release: '5.15-secret', uptime: 9999999 } });
      return send(404, { code: 'not_found' });
    });
  });
  return new Promise((r) => srv.listen(0, '127.0.0.1', () => r({ srv, url: `http://127.0.0.1:${srv.address().port}` })));
}
const HIDE = { NODERED_HIDDEN_FLOWS: 'HR*', NODERED_HIDDEN_NODES: 'cfgH,hidn', NODERED_SHOW_CODE: '1' };
async function setup(extra = {}, m = {}) {
  mode = { perms: 'read', canWrite: false, open: false, ...m }; seen.length = 0;
  const up = await upstream();
  const app = createApp({ upstreamEnv: { NODERED_URL: up.url, NODERED_USERNAME: 'reader', NODERED_PASSWORD: PASS, ...extra }, env: {}, dataDir: null, users: testUsers(kit), clients: kit.loadClients({}) });
  const s = await listen(app); const tok = await token(s.base, { user: 'reader', scope: 'read' });
  return { up, s, tok, close: () => { s.srv.close(); up.srv.close(); } };
}
const run = async (x, name, body) => { const r = await call(x.s.base, `nodered.${name}`, x.tok, body); return { status: r.status, text: await r.text() }; };
const data = (r) => JSON.parse(r.text).data;
const LEAK = /abcDEF123456|jane@example|ops@example|URLKEY12345|topsecretpw|CTX-SECRET|SECRET-|svc-PASSWORD|nr-token|hr\.internal|HR private|5\.15-secret|\/srv\//;

test('manifest: 17 read-only tools, no write / deploy / install / inject tool', () => {
  const t = tools({ cfg: () => ({}) });
  assert.strictEqual(t.length, 17);
  for (const x of t) { assert.strictEqual(x.required_scope, 'read'); assert.strictEqual(x.input_schema.additionalProperties, false); assert.ok(x.annotations.readOnlyHint); }
  assert.ok(!t.some((x) => /^nodered\.(create|update|delete|deploy|install|remove|set|inject|enable|disable|import|restart|start|stop)/i.test(x.name)));
});

test('no inbound token -> 401; login asks scope read; password and token never come back', async () => {
  const x = await setup(HIDE);
  try {
    assert.strictEqual((await call(x.s.base, 'nodered.getServerInfo', null, {})).status, 401);
    for (const [n, a] of [['getServerInfo', {}], ['getMyProfile', {}], ['getDiagnostics', {}], ['listFlows', {}], ['getFlowStats', {}]]) { const r = await run(x, n, a); assert.strictEqual(r.status, 200, n); assert.ok(!LEAK.test(r.text), `${n}: ${r.text.slice(0, 200)}`); }
    const login = seen.filter((q) => q.method === 'POST' && q.url === '/auth/token'); assert.ok(login.length >= 1); assert.strictEqual(new URLSearchParams(login[0].body).get('scope'), 'read');
  } finally { x.close(); }
});

test('only allow-listed requests: GET reads, the login POST and the one DELETE probe of a flow id that cannot exist; never credentials / context values / writes', async () => {
  const x = await setup(HIDE);
  try {
    for (const [n, a] of [['getServerInfo', {}], ['listFlows', {}], ['getFlow', { id: 't1' }], ['getNode', { id: 'n2' }], ['findNodes', { query: 'greet' }], ['listSubflows', {}], ['listConfigNodes', {}], ['listGroups', {}], ['getFlowStats', {}], ['listDisabledNodes', {}], ['listHttpEndpoints', {}], ['listExternalConnections', {}], ['listInstalledNodeModules', {}], ['getNodeModule', { module: 'node-red' }], ['getDiagnostics', {}], ['listContextKeys', {}], ['listContextKeys', { scope: 'flow', flow_id: 't1' }]]) { const r = await run(x, n, a); assert.strictEqual(r.status, 200, `${n}: ${r.text.slice(0, 160)}`); }
    for (const q of seen) {
      const ok = q.method === 'GET' || (q.method === 'POST' && q.url === '/auth/token') || (q.method === 'DELETE' && /^\/flow\/qa-probe-[0-9a-f]{16}$/.test(q.url));
      assert.ok(ok, `${q.method} ${q.url}`); assert.ok(!/credentials|\/library|\/projects|\/context\/global\//.test(q.url), q.url);
      if (q.url !== '/auth/token' && q.url !== '/auth/login') assert.strictEqual(q.auth, `Bearer ${TOK}`, q.url);
    }
    assert.ok(ALLOWED.size === 11);
  } finally { x.close(); }
});

test('fail closed: a token that can write (probe not refused), a user with permission *, no login while one is needed -> unsafe_credential; an open Node-RED is allowed and says so', async () => {
  for (const [m, env, re] of [[{ canWrite: true }, {}, /write probe was not refused/], [{ perms: '*' }, {}, /not read/], [{}, { NODERED_USERNAME: '', NODERED_PASSWORD: '' }, /needs a login/]]) {
    const x = await setup(env, m);
    try { const r = await run(x, 'listFlows', {}); assert.notStrictEqual(r.status, 200); assert.match(r.text, /not verified read-only|unsafe_credential/); const p = await run(x, 'getMyProfile', {}); assert.strictEqual(data(p).read_only_check.passed, false); assert.match(JSON.stringify(data(p).read_only_check.reasons), re); } finally { x.close(); }
  }
  const o = await setup({ NODERED_USERNAME: '', NODERED_PASSWORD: '' }, { open: true });
  try { const r = await run(o, 'listFlows', {}); assert.strictEqual(r.status, 200); const p = data(await run(o, 'getMyProfile', {})); assert.strictEqual(p.read_only_check.mode, 'open'); assert.match(p.read_only_check.note, /open/); assert.ok(!seen.some((q) => q.method === 'DELETE')); } finally { o.close(); }
});

test('hide-list: hidden tab, its nodes, hidden config node and single hidden node vanish and answer 404; links and broker refs to them are dropped / shown hidden; counts exclude them', async () => {
  const x = await setup(HIDE);
  try {
    assert.deepStrictEqual(data(await run(x, 'listFlows', {})).flows.map((f) => f.id), ['t1']);
    for (const [n, a] of [['getFlow', { id: 't2' }], ['getNode', { id: 'h1' }], ['getNode', { id: 'cfgH' }], ['getNode', { id: 'hidn' }], ['getNode', { id: 'nope' }], ['listGroups', { flow_id: 't2' }], ['listContextKeys', { scope: 'flow', flow_id: 't2' }], ['findNodes', { query: 'ab', flow_id: 't2' }]]) assert.strictEqual((await run(x, n, a)).status, 404, `${n} ${JSON.stringify(a)}`);
    assert.deepStrictEqual(data(await run(x, 'listSubflows', {})).subflows.map((s) => s.id), ['sf1']);
    assert.deepStrictEqual(data(await run(x, 'listConfigNodes', {})).config_nodes.map((c) => c.id), ['cfgA']);
    assert.strictEqual(data(await run(x, 'findNodes', { query: 'payroll' })).total, 0);
    assert.strictEqual(data(await run(x, 'findNodes', { query: 'hidden' })).total, 0);
    const st = data(await run(x, 'getFlowStats', {})); assert.strictEqual(st.tabs, 1); assert.strictEqual(st.nodes, 9); assert.ok(!JSON.stringify(st).includes('HR'));
    const lo = data(await run(x, 'getNode', { id: 'n6' })); assert.deepStrictEqual(lo.config.links, ['n7']);
    const out = data(await run(x, 'getNode', { id: 'n5' })); assert.strictEqual(out.config.broker, '[hidden]');
    assert.deepStrictEqual(data(await run(x, 'listHttpEndpoints', {})).endpoints.map((e) => e.url), ['/pub/hello']);
    const ex = data(await run(x, 'listExternalConnections', {})); assert.ok(!JSON.stringify(ex).includes('hr.internal'));
  } finally { x.close(); }
});

test('redaction: code literals, URL query strings, secret-named fields, descriptions; context values and credentials never; code hidden unless the operator allows it', async () => {
  const x = await setup(HIDE);
  try {
    const c = data(await run(x, 'getNode', { id: 'n2' })); assert.ok(!LEAK.test(JSON.stringify(c)), JSON.stringify(c)); assert.match(c.config.code, /REDACTED-LITERAL/);
    const r = data(await run(x, 'getNode', { id: 'n3' })); assert.ok(!/URLKEY|topsecretpw/.test(JSON.stringify(r))); assert.strictEqual(r.config.password, '[REDACTED]'); assert.match(r.config.url, /query hidden/);
    const k = data(await run(x, 'listContextKeys', {})); assert.ok(!/CTX-SECRET/.test(JSON.stringify(k))); assert.deepStrictEqual(k.stores[0].keys.map((a) => a.key).sort(), ['apiToken', 'siteName']);
    const fl = await run(x, 'getFlow', { id: 't1' }); assert.ok(!/ops@example/.test(fl.text));
    const nm = await run(x, 'getNodeModule', { module: 'node-red' }); assert.ok(!/\/srv\//.test(nm.text)); assert.strictEqual(data(nm).sets[1].has_error, true);
    const lm = await run(x, 'listInstalledNodeModules', {}); assert.ok(!/\/srv\//.test(lm.text));
  } finally { x.close(); }
  const y = await setup({ NODERED_HIDDEN_FLOWS: 'HR*' });   // default: code not returned
  try { const c = data(await run(y, 'getNode', { id: 'n2' })); assert.match(c.config.code, /not returned/); assert.ok(!/FAKE-META/.test(JSON.stringify(c))); } finally { y.close(); }
});

test('validation: injection, traversal, bounds, unknown parameters -> 422', async () => {
  const x = await setup(HIDE);
  try {
    for (const [n, a] of [['getFlow', {}], ['getFlow', { id: '../settings' }], ['getFlow', { id: 't1?x=1' }], ['getFlow', { id: 't1/../x' }], ['getNode', { id: '' }], ['getNode', { id: 'a b' }], ['getNode', { id: 7 }], ['findNodes', {}], ['findNodes', { query: 'a' }], ['findNodes', { query: 'ab', flow_id: '../x' }], ['getNodeModule', { module: '../etc/passwd' }], ['getNodeModule', { module: 'node-red/../x' }], ['getNodeModule', {}], ['listFlows', { limit: 0 }], ['listFlows', { limit: 5000 }], ['listFlows', { disabled: 'maybe' }], ['listContextKeys', { scope: 'user' }], ['listContextKeys', { scope: 'flow' }], ['listContextKeys', { scope: 'global', flow_id: 't1' }], ['getServerInfo', { x: 1 }]]) assert.strictEqual((await run(x, n, a)).status, 422, `${n} ${JSON.stringify(a)}`);
  } finally { x.close(); }
});

test('unit: validators and config', () => {
  assert.strictEqual(v.module('@scope/node-red-contrib-x', 'm'), '@scope/node-red-contrib-x');
  assert.throws(() => v.module('a/../b', 'm')); assert.throws(() => v.id('x/y', 'id'));
  const c = config({ NODERED_HIDDEN_FLOWS: 'HR*, Secret tab', NODERED_HIDDEN_NODES: 'n1' });
  assert.ok(c.hideFlow('x', 'HR private') && c.hideFlow('Secret tab') && !c.hideFlow('x', 'Public') && c.hideNode('n1') && !c.hideNode('n2') && c.showCode === false);
});

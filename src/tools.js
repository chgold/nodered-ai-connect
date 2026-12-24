'use strict';
/**
 * Node-RED AI Connect - core (free) tools. READ ONLY: every tool has required_scope 'read'. Creating / updating / deleting flows, full deploys, installing / enabling / removing node modules, firing inject nodes and every other change
 * belong to the Pro package (separate; user confirmation there; v1's create_flow / update_flow / delete_flow / deploy_full_flows / install_node / set_node_enabled / remove_node / inject moved there). Built against Node-RED 4.1.20 - Deep Research round; every route was called live.
 * ISOLATION (verified live): the sidecar logs in with scope read and proves with a harmless probe that the token cannot write (fail closed). Node-RED has users but no per-flow access control, so the operator hide-list
 * (NODERED_HIDDEN_FLOWS / NODERED_HIDDEN_NODES) is the per-flow guard: hidden tabs, their nodes, hidden config nodes and links to them vanish from every list, count and aggregate, and by id answer 404 like a missing one.
 * PRIVACY: function code, descriptions, topics and URLs are free text and often hold secrets - they pass src/services/redact.js (secrets always; e-mails and IPs by default), function code is cut, URLs lose their query string,
 * fields named like a secret are blanked. Context VALUES are never returned (key names and types only). Credentials of config nodes are not in the flows answer (verified) and are never asked for.
 * NOT offered: /credentials, context values, library, projects, debug / comms websockets, runtime logs, flow export / deploy, node module install, the flows revision hash (it covers hidden flows).
 */
const { v, bad, notFound, clip, arr } = require('./services/noderedApi');

const TOP = 100;
const LAYOUT = new Set(['x', 'y', 'w', 'h', 'z', 'wires', 'id', 'type', 'name', 'd', 'g', 'credentials', 'info', 'func', 'initialize', 'finalize', 'template']);
/** a quoted string that looks like a key or token (16+ characters of letters, digits and - _ . = + /, with at least one letter and one digit) is blanked: redaction by name cannot see `const k = '...'` */
const literals = (code) => String(code).replace(/(['"`])(?=[A-Za-z0-9_.=+\/-]{16,}\1)(?=[^'"`]*\d)(?=[^'"`]*[A-Za-z])[A-Za-z0-9_.=+\/-]{16,}\1/g, '$1[REDACTED-LITERAL]$1');
const SECRET_KEY = /pass(?:word|wd)?|secret|token|api[_-]?key|apikey|private|credential|auth|cookie|signature|bearer/i;

function tools(api) {
  const T = [];
  const add = (def, handler) => T.push({
    ...def,
    annotations: { readOnlyHint: true, destructiveHint: false },
    handler: async (params) => {
      const p = params || {};
      for (const k of Object.keys(p)) if (!Object.prototype.hasOwnProperty.call(def.input_schema.properties, k) && k !== 'confirmation_id') throw bad(`unknown parameter: ${k}`);
      return handler(p);
    },
  });
  const limitOf = (p, c, def = TOP) => (p.limit === undefined || p.limit === null || p.limit === '' ? Math.min(def, c.maxEntries) : v.int(p.limit, 'limit', 1, c.maxEntries));
  const cut = (list, max) => ({ items: list.slice(0, max), truncated: list.length > max, total: list.length });
  const LIM = { type: 'integer', minimum: 1, maximum: 1000, description: 'maximum rows (default 100)' };
  const ID = (d) => ({ type: 'string', minLength: 1, maxLength: 64, description: d });

  /** the visible world: tabs, subflows, groups, config nodes and nodes, with the hide-list applied everywhere */
  async function world() {
    await api.requireReadOnly();
    const c = api.cfg();
    const r = await api.get('GET /flows', {}, { apiV2: true });
    const all = r.json && Array.isArray(r.json.flows) ? r.json.flows : Array.isArray(r.json) ? r.json : null;
    if (!all) throw bad('Node-RED did not answer a flow list');
    const hiddenZ = new Set(); const tabs = []; const subflows = []; const byId = new Map();
    for (const n of all) if (n && n.id) byId.set(n.id, n);
    for (const n of all) {
      if (!n || !n.id) continue;
      if (n.type === 'tab' || n.type === 'subflow') { if (c.hideFlow(n.id, n.label, n.name) || c.hideNode(n.id)) hiddenZ.add(n.id); }
    }
    const vis = (n) => !c.hideNode(n.id) && !(n.z && hiddenZ.has(n.z));
    const nodes = []; const groups = []; const configs = [];
    for (const n of all) {
      if (!n || !n.id) continue;
      if (n.type === 'tab') { if (!hiddenZ.has(n.id)) tabs.push(n); continue; }
      if (n.type === 'subflow') { if (!hiddenZ.has(n.id)) subflows.push(n); continue; }
      if (!vis(n)) continue;
      if (n.type === 'group') { groups.push(n); continue; }
      if (!n.z) configs.push(n); else nodes.push(n);
    }
    const visibleIds = new Set([...tabs, ...subflows, ...groups, ...configs, ...nodes].map((n) => n.id));
    return { c, all, tabs, subflows, groups, configs, nodes, visibleIds, byId, hiddenZ };
  }
  const flowLabel = (w, id) => { const t = w.byId.get(id); return t ? clip(w.c.redact(t.label || t.name || id), 100) : undefined; };
  const sum = (w, n) => ({ id: n.id, type: n.type, name: clip(w.c.redact(n.name || ''), 100) || undefined, flow: n.z || undefined, flow_label: n.z ? flowLabel(w, n.z) : undefined, disabled: n.d === true || undefined });
  /** url without userinfo, query string or fragment */
  const safeUrl = (u) => { const s = String(u === undefined || u === null ? '' : u); const m = /^([a-z][a-z0-9+.-]*:\/\/)([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?$/i.exec(s); if (!m) return clip(s.replace(/[?#].*$/, '') + (/[?#]/.test(s) ? '?[query hidden]' : ''), 200); const host = m[2].replace(/^[^@]*@/, ''); return clip(`${m[1]}${host}${m[3]}${m[4] ? '?[query hidden]' : ''}`, 200); };
  const hostOf = (u) => { const m = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/?#]*@)?(\[[^\]]+\]|[^:/?#]+)(?::(\d+))?/i.exec(String(u || '')); return m ? { host: m[1], port: m[2] ? Number(m[2]) : undefined } : null; };
  const scalar = (w, k, val) => {
    if (SECRET_KEY.test(k)) return '[REDACTED]';
    if (typeof val === 'string') return /(^|_)url$/i.test(k) || k === 'url' || k === 'path' && /^https?:/i.test(val) ? safeUrl(val) : clip(w.c.redact(val), 300);
    if (typeof val === 'number' || typeof val === 'boolean' || val === null) return val;
    if (Array.isArray(val)) return val.slice(0, 30).map((x) => (typeof x === 'object' && x ? clip(w.c.redact(JSON.stringify(x)), 200) : scalar(w, k, x)));
    if (typeof val === 'object') return clip(w.c.redact(JSON.stringify(Object.fromEntries(Object.entries(val).map(([a, b]) => [a, SECRET_KEY.test(a) ? '[REDACTED]' : b])))), 300);
    return undefined;
  };
  /** full detail of one node: layout and credentials dropped, scalar fields redacted, code cut, references to hidden nodes shown as hidden */
  const detail = (w, n) => {
    const o = sum(w, n); const f = {};
    for (const [k, val] of Object.entries(n)) {
      if (LAYOUT.has(k)) continue;
      if (typeof val === 'string' && w.byId.has(val) && !w.visibleIds.has(val) && k !== 'z') { f[k] = '[hidden]'; continue; }
      if (k === 'links') { f.links = arr(val).filter((x) => w.visibleIds.has(x)); continue; }
      const s = scalar(w, k, val); if (s !== undefined) f[k] = s;
    }
    if (typeof n.broker === 'string' && w.byId.has(n.broker)) { const b = w.byId.get(n.broker); f.broker = w.visibleIds.has(b.id) ? { id: b.id, name: clip(w.c.redact(b.name || ''), 100) } : '[hidden]'; }
    const code = (x) => (w.c.showCode ? clip(w.c.redact(literals(x)), w.c.maxCodeChars) : `[code is not returned (operator setting NODERED_SHOW_CODE=0), ${String(x).length} characters]`);
    if (typeof n.func === 'string') f.code = code(n.func);
    if (typeof n.template === 'string') f.template = code(n.template);
    if (typeof n.initialize === 'string' && n.initialize) f.initialize = code(n.initialize);
    if (typeof n.finalize === 'string' && n.finalize) f.finalize = code(n.finalize);
    if (typeof n.info === 'string' && n.info) f.description = clip(w.c.redact(n.info), 600);
    o.wires = arr(n.wires).map((port) => arr(port).filter((x) => w.visibleIds.has(x)));
    o.config = f;
    return o;
  };
  const refsTo = (w, id) => w.nodes.filter((n) => Object.values(n).some((x) => x === id)).length;

  add({
    name: 'nodered.getServerInfo',
    description: 'Check that Node-RED answers and report its version, whether the flows are running, how the admin API is protected (login or open) and how many flow tabs, nodes and config nodes the operator hide-list leaves visible. (Paths, settings, credentials and the revision hash are not returned.)',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    const s = await api.requireReadOnly(); const w = await world();
    const set = await api.get('GET /settings'); const st = await api.get('GET /flows/state');
    return { reachable: true, version: clip(set.json && set.json.version, 40) || null, flows_state: clip(st.json && st.json.state, 20) || null, admin_api: s.mode === 'open' ? 'open (no login)' : 'login required', tabs: w.tabs.length, subflows: w.subflows.length, nodes: w.nodes.length, config_nodes: w.configs.length };
  });

  add({
    name: 'nodered.getMyProfile',
    description: "What the sidecar's Node-RED login is and what the operator allows: whether it passed the read-only check (a token that can write makes every other tool refuse), the permission Node-RED reports, the answer limits, what is redacted, and how many tabs and nodes the operator hid. Passwords and tokens are never shown.",
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    const c = api.cfg(); const s = await api.verify(true);
    return { read_only_check: { passed: s.read_only, mode: s.mode, token_permissions: s.permissions === null ? null : clip(JSON.stringify(s.permissions), 40), reasons: s.reasons.map((x) => clip(x, 200)), note: s.note ? clip(s.note, 300) : 'the sidecar asks for scope read at login and proves with a harmless probe that the token cannot write' },
      login_user: c.user ? clip(c.user, 60) : null,
      hidden: { flows: c.hiddenFlows.length, nodes: c.hiddenNodes.length }, code_returned: c.showCode,
      limits: { max_entries: c.maxEntries, max_code_chars: c.maxCodeChars, max_answer_bytes: c.maxBytes },
      redaction: { secrets: 'always redacted', emails: c.redactor.emails, ips: c.redactor.ips, custom_patterns: c.redactor.extra, urls: 'query strings are removed', context_values: 'never returned' } };
  });

  add({
    name: 'nodered.listFlows',
    description: 'List the flow tabs the operator has not hidden, in pages: id, label, whether the tab is disabled and how many nodes it holds. Optionally only enabled or only disabled tabs.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { disabled: { type: 'boolean', description: 'true = only disabled tabs, false = only enabled tabs' }, limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const dis = p.disabled === undefined ? null : v.bool(p.disabled, 'disabled');
    const rows = w.tabs.filter((t) => dis === null || (t.disabled === true) === dis).map((t) => ({ id: t.id, label: clip(w.c.redact(t.label || ''), 100), disabled: t.disabled === true, node_count: w.nodes.filter((n) => n.z === t.id).length })).sort((a, b) => a.label.localeCompare(b.label));
    const o = cut(rows, limitOf(p, w.c)); return { count: o.items.length, total: o.total, truncated: o.truncated, flows: o.items };
  });

  add({
    name: 'nodered.getFlow',
    description: 'One flow tab by id: label, disabled flag, description (secrets redacted) and its nodes as a short list (id, type, name, disabled), plus its groups. Unknown or hidden tabs answer not found.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { id: ID('tab id as listFlows returns it') }, required: ['id'], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const id = v.id(p.id); const t = w.tabs.find((x) => x.id === id); if (!t) throw notFound();
    const ns = w.nodes.filter((n) => n.z === id); const o = cut(ns.map((n) => sum(w, n)), w.c.maxEntries);
    return { id, label: clip(w.c.redact(t.label || ''), 100), disabled: t.disabled === true, description: t.info ? clip(w.c.redact(t.info), 600) : undefined, node_count: ns.length, truncated: o.truncated, nodes: o.items, groups: w.groups.filter((g) => g.z === id).map((g) => ({ id: g.id, name: clip(w.c.redact(g.name || ''), 100) })) };
  });

  add({
    name: 'nodered.getNode',
    description: 'One node or config node by id with its settings: type, name, flow, wires to visible nodes, and its fields with secrets redacted (code cut, URLs without query strings, references to hidden nodes shown as hidden). Credentials are never part of it. Unknown or hidden ids answer not found.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { id: ID('node id as getFlow / searchNodes returns it') }, required: ['id'], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const id = v.id(p.id); const n = [...w.nodes, ...w.configs].find((x) => x.id === id); if (!n) throw notFound();
    const d = detail(w, n); if (!n.z) d.used_by_nodes = refsTo(w, id); return d;
  });

  add({
    name: 'nodered.findNodes',
    description: 'Find nodes whose NAME, TYPE or id contains some text (plain text, case-insensitive, at least 2 characters), optionally only one node type or one flow tab. Searches those visible fields only, never code, topics, URLs or descriptions.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { query: { type: 'string', minLength: 2, maxLength: 100, description: 'text to look for in the node name, type or id' }, type: { type: 'string', maxLength: 80, description: 'only nodes of exactly this type (for example function)' }, flow_id: ID('only nodes of this tab'), limit: LIM }, required: ['query'], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const q = v.text(p.query, 'query', 2, 100).toLowerCase(); const type = p.type === undefined || p.type === '' ? null : v.text(p.type, 'type', 1, 80); const fid = p.flow_id === undefined || p.flow_id === '' ? null : v.id(p.flow_id, 'flow_id');
    if (fid && !w.tabs.some((t) => t.id === fid) && !w.subflows.some((t) => t.id === fid)) throw notFound();
    const rows = [...w.nodes, ...w.configs].filter((n) => (!type || n.type === type) && (!fid || n.z === fid) && [n.name, n.type, n.id].some((x) => String(x || '').toLowerCase().includes(q))).map((n) => sum(w, n));
    const o = cut(rows, limitOf(p, w.c)); return { query: q, count: o.items.length, total: o.total, truncated: o.truncated, nodes: o.items };
  });

  add({
    name: 'nodered.listSubflows',
    description: 'List the subflows (reusable flow definitions) the operator has not hidden: id, name, category, number of inputs and outputs and how many visible nodes use each one.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const rows = w.subflows.map((s) => ({ id: s.id, name: clip(w.c.redact(s.name || ''), 100), category: clip(s.category, 60) || undefined, inputs: arr(s.in).length, outputs: arr(s.out).length, instances: w.nodes.filter((n) => n.type === `subflow:${s.id}`).length, description: s.info ? clip(w.c.redact(s.info), 300) : undefined })).sort((a, b) => a.name.localeCompare(b.name));
    const o = cut(rows, limitOf(p, w.c)); return { count: o.items.length, total: o.total, truncated: o.truncated, subflows: o.items };
  });

  add({
    name: 'nodered.listConfigNodes',
    description: 'List the global config nodes (shared settings such as MQTT brokers, TLS and websocket listeners) the operator has not hidden: id, type, name, how many visible nodes use each one, and its non-secret settings. Credentials are never returned.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { type: { type: 'string', maxLength: 80, description: 'only config nodes of exactly this type (for example mqtt-broker)' }, limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const type = p.type === undefined || p.type === '' ? null : v.text(p.type, 'type', 1, 80);
    const rows = w.configs.filter((n) => !type || n.type === type).map((n) => { const d = detail(w, n); return { id: n.id, type: n.type, name: d.name, used_by_nodes: refsTo(w, n.id), settings: d.config }; }).sort((a, b) => a.type.localeCompare(b.type) || String(a.name).localeCompare(String(b.name)));
    const o = cut(rows, limitOf(p, w.c, 50)); return { count: o.items.length, total: o.total, truncated: o.truncated, config_nodes: o.items };
  });

  add({
    name: 'nodered.listGroups',
    description: 'List the visual groups inside the visible flow tabs: id, name, tab and how many nodes each holds.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { flow_id: ID('only groups of this tab'), limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const fid = p.flow_id === undefined || p.flow_id === '' ? null : v.id(p.flow_id, 'flow_id'); if (fid && !w.tabs.some((t) => t.id === fid)) throw notFound();
    const rows = w.groups.filter((g) => !fid || g.z === fid).map((g) => ({ id: g.id, name: clip(w.c.redact(g.name || ''), 100), flow: g.z, nodes: w.nodes.filter((n) => n.g === g.id).length }));
    const o = cut(rows, limitOf(p, w.c)); return { count: o.items.length, total: o.total, truncated: o.truncated, groups: o.items };
  });

  add({
    name: 'nodered.getFlowStats',
    description: 'Overview computed from the visible flows only: tabs, disabled tabs, subflows, config nodes, nodes, disabled nodes, the most used node types and the node count per tab. Hidden tabs and nodes are not counted.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    const w = await world(); const types = {}; for (const n of w.nodes) types[n.type] = (types[n.type] || 0) + 1;
    return { tabs: w.tabs.length, disabled_tabs: w.tabs.filter((t) => t.disabled === true).length, subflows: w.subflows.length, config_nodes: w.configs.length, groups: w.groups.length, nodes: w.nodes.length, disabled_nodes: w.nodes.filter((n) => n.d === true).length,
      node_types: Object.entries(types).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 30).map(([type, count]) => ({ type, count })), per_tab: w.tabs.map((t) => ({ id: t.id, label: clip(w.c.redact(t.label || ''), 100), nodes: w.nodes.filter((n) => n.z === t.id).length })) };
  });

  add({
    name: 'nodered.listDisabledNodes',
    description: 'List the individual nodes that are switched off inside the visible flow tabs, and the tabs that are disabled. Computed from the visible flows.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const rows = w.nodes.filter((n) => n.d === true).map((n) => sum(w, n)); const o = cut(rows, limitOf(p, w.c));
    return { disabled_tabs: w.tabs.filter((t) => t.disabled === true).map((t) => ({ id: t.id, label: clip(w.c.redact(t.label || ''), 100) })), count: o.items.length, total: o.total, truncated: o.truncated, nodes: o.items };
  });

  add({
    name: 'nodered.listHttpEndpoints',
    description: 'List the HTTP endpoints the visible flows expose (http in nodes): method, URL path, node, tab, and whether the tab or node is disabled. Useful for an inventory of what Node-RED serves.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const rows = w.nodes.filter((n) => n.type === 'http in').map((n) => ({ id: n.id, method: String(n.method || '').toUpperCase(), url: clip(String(n.url || '').replace(/[?#].*$/, ''), 200), name: clip(w.c.redact(n.name || ''), 100) || undefined, flow: n.z, flow_label: flowLabel(w, n.z), disabled: n.d === true || (w.byId.get(n.z) || {}).disabled === true })).sort((a, b) => a.url.localeCompare(b.url));
    const o = cut(rows, limitOf(p, w.c)); return { count: o.items.length, total: o.total, truncated: o.truncated, endpoints: o.items };
  });

  add({
    name: 'nodered.listExternalConnections',
    description: 'List where the visible flows connect to: MQTT brokers (host and port), http request nodes (scheme, host, path - never the query string), websocket and TCP nodes. Hosts only, no credentials, no query strings.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const rows = [];
    for (const n of w.configs) if (n.type === 'mqtt-broker') rows.push({ kind: 'mqtt-broker', id: n.id, name: clip(w.c.redact(n.name || ''), 100) || undefined, host: clip(w.c.redact(n.broker), 200), port: Number(n.port) || undefined, tls: n.usetls === true || !!n.tls || undefined, used_by_nodes: refsTo(w, n.id) });
    for (const n of [...w.configs, ...w.nodes]) {
      if (n.type === 'http request' && n.url) { const h = hostOf(n.url); rows.push({ kind: 'http request', id: n.id, name: clip(w.c.redact(n.name || ''), 100) || undefined, flow: n.z, flow_label: flowLabel(w, n.z), method: n.method, url: safeUrl(n.url), host: h ? clip(w.c.redact(h.host), 200) : undefined, port: h ? h.port : undefined }); }
      else if (['websocket-client', 'tcp request', 'tcp in', 'udp in', 'udp out'].includes(n.type)) rows.push({ kind: n.type, id: n.id, name: clip(w.c.redact(n.name || ''), 100) || undefined, flow: n.z || undefined, host: clip(w.c.redact(n.server || n.addr || (n.path && hostOf(n.path) && hostOf(n.path).host) || ''), 200) || undefined, port: Number(n.port || n.serverport) || undefined, url: n.path && /^wss?:/i.test(n.path) ? safeUrl(n.path) : undefined });
    }
    const o = cut(rows, limitOf(p, w.c)); return { count: o.items.length, total: o.total, truncated: o.truncated, connections: o.items };
  });

  add({
    name: 'nodered.listInstalledNodeModules',
    description: 'List the installed node modules (the palette): module name, version, how many node sets and node types it brings, and whether they are enabled. (File paths and load errors are not returned.)',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { limit: LIM }, required: [], additionalProperties: false },
  }, async (p) => {
    await api.requireReadOnly(); const c = api.cfg(); const r = await api.get('GET /nodes');
    if (!Array.isArray(r.json)) throw bad('Node-RED did not answer the node list');
    const mods = {}; for (const s of r.json) { const m = String(s.module || 'unknown'); const o = mods[m] = mods[m] || { module: m, version: clip(s.version, 40), sets: 0, types: 0, disabled_sets: 0, user_installed: false }; o.sets += 1; o.types += arr(s.types).length; if (s.enabled === false) o.disabled_sets += 1; if (s.user) o.user_installed = true; }
    const rows = Object.values(mods).sort((a, b) => a.module.localeCompare(b.module)); const o = cut(rows, limitOf(p, c)); return { count: o.items.length, total: o.total, truncated: o.truncated, modules: o.items };
  });

  add({
    name: 'nodered.getNodeModule',
    description: 'One installed node module with its node sets: set name, node types, enabled flag and whether it has a load error (the error text is not returned).',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { module: { type: 'string', minLength: 1, maxLength: 120, description: 'module name as listInstalledNodeModules returns it, for example node-red' } }, required: ['module'], additionalProperties: false },
  }, async (p) => {
    await api.requireReadOnly(); const mod = v.module(p.module); const r = await api.get('GET /nodes/:module', { module: mod });
    if (r.status !== 200 || !r.json) throw notFound();
    return { module: clip(r.json.name, 120), version: clip(r.json.version, 40), sets: arr(r.json.nodes).slice(0, 200).map((s) => ({ name: clip(s.name, 80), types: arr(s.types).slice(0, 50).map((x) => clip(x, 80)), enabled: s.enabled !== false, has_error: !!s.err })) };
  });

  add({
    name: 'nodered.getDiagnostics',
    description: 'Runtime health: Node-RED and Node.js versions, whether the flows are started, memory use, operating system type and architecture (no host uptime, names or paths), and security posture (admin login on or off, node HTTP auth set or not, editor disabled, context storage module). No paths, no host names, no settings values.',
    required_scope: 'read',
    input_schema: { type: 'object', properties: {}, required: [], additionalProperties: false },
  }, async () => {
    await api.requireReadOnly(); const r = await api.get('GET /diagnostics'); const d = r.json || {}; const rt = d.runtime || {}; const rs = rt.settings || {}; const mem = (d.nodejs || {}).memoryUsage || {}; const os = d.os || {};
    const ctx = rs.contextStorage && typeof rs.contextStorage === 'object' ? Object.values(rs.contextStorage).map((x) => clip(x && x.module, 40)).filter(Boolean) : [];
    return { node_red_version: clip(rt.version, 40) || null, started: rt.isStarted === true, flows_state: clip(rt.flows && rt.flows.state, 20) || null, nodejs_version: clip((d.nodejs || {}).version, 30) || null, memory_rss_mb: typeof mem.rss === 'number' ? Math.round(mem.rss / 1048576) : undefined, heap_used_mb: typeof mem.heapUsed === 'number' ? Math.round(mem.heapUsed / 1048576) : undefined, os: { type: clip(os.type, 30), arch: clip(os.arch, 20), containerised: os.containerised === true },
      security: { admin_auth: rs.adminAuth === 'SET', node_http_auth: rs.httpNodeAuth === 'SET', editor_disabled: rs.disableEditor === true }, context_storage: ctx };
  });

  add({
    name: 'nodered.listContextKeys',
    description: 'List the NAMES and types of the values stored in global context, or in the context of one visible flow tab. Values are never returned (they often hold secrets).',
    required_scope: 'read',
    input_schema: { type: 'object', properties: { scope: { type: 'string', enum: ['global', 'flow'], description: 'global (default) or flow' }, flow_id: ID('tab id, required for scope flow') }, required: [], additionalProperties: false },
  }, async (p) => {
    const w = await world(); const scope = p.scope === undefined || p.scope === '' ? 'global' : v.oneOf(p.scope, 'scope', ['global', 'flow']);
    let r; let fid;
    if (scope === 'flow') { fid = v.id(p.flow_id === undefined ? '' : p.flow_id, 'flow_id'); if (!w.tabs.some((t) => t.id === fid)) throw notFound(); r = await api.get('GET /context/flow/:id', { id: fid }); }
    else { if (p.flow_id !== undefined && p.flow_id !== '') throw bad('flow_id is only for scope flow'); r = await api.get('GET /context/global'); }
    if (r.status !== 200 || !r.json) throw notFound();
    const stores = Object.entries(r.json).map(([store, keys]) => ({ store: clip(store, 40), keys: Object.entries(keys && typeof keys === 'object' ? keys : {}).slice(0, 200).map(([k, val]) => ({ key: clip(w.c.redact(k), 100), type: clip(String((val && val.format) || 'unknown').replace(/\[\d+\]$/, ''), 30) })) }));
    return { scope, flow_id: fid, stores };
  });

  return T;
}

module.exports = { tools };

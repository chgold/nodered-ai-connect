'use strict';
/*
 * Node-RED AI Connect — Servio Protocol sidecar
 * Wraps the Node-RED Admin REST API (self-hosted flow-based automation / IoT wiring, Node.js).
 *
 * AUTH: when adminAuth is configured, Node-RED issues a Bearer token via POST /auth/token
 *   (OAuth2 password grant). The sidecar can either hold a static NODERED_TOKEN from env, OR log in
 *   with NODERED_USER + NODERED_PASSWORD and cache the token (Shiori-style). Tokens are session-based
 *   and do not expire by default. If adminAuth is NOT configured the API is open (no auth).
 *
 * BASE URL (self-hosted): http://<host>:1880   (Admin API endpoints are at the root, e.g. /flows).
 *
 * GOTCHAS: PUT /flows replaces the ENTIRE flow config (full deploy) — always GET first, merge, then
 *   PUT; /flows/{id} is a whole tab (nodes inside have their own ids); the API version header
 *   "Node-RED-API-Version: v2" is recommended so /flows returns {flows, rev}; auth is Bearer from
 *   /auth/token (password grant, form-encoded), not Basic; default port 1880.
 *
 * ENV:
 *   NODERED_URL      (e.g. http://localhost:1880)
 *   NODERED_TOKEN    (static Bearer token; OR use user+password below)
 *   NODERED_USER     (username, if logging in for a token)
 *   NODERED_PASSWORD (password, if logging in for a token)
 *   PORT             (default 3381)
 *   AICONNECT_EDITION (free|pro, default free)
 */

const express = require('express');
const fetch = require('node-fetch');

const EDITION = (process.env.AICONNECT_EDITION || 'free').toLowerCase();

let _token = null;

function config() {
  const base = (process.env.NODERED_URL || '').replace(/\/+$/, '');
  const staticToken = process.env.NODERED_TOKEN || '';
  const user = process.env.NODERED_USER || '';
  const password = process.env.NODERED_PASSWORD || '';
  return { base, staticToken, user, password };
}

async function login() {
  const { base, user, password } = config();
  if (!user) { const e = new Error('NODERED_TOKEN or NODERED_USER not configured'); e.statusCode = 500; e.code = 'config_error'; throw e; }
  const body = new URLSearchParams({ client_id: 'node-red-admin', grant_type: 'password', scope: '*', username: user, password }).toString();
  let res;
  try {
    res = await fetch(base + '/auth/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' }, body });
  } catch (err) {
    const e = new Error(`Node-RED login failed: ${err.message}`); e.statusCode = 502; e.code = 'upstream_unreachable'; throw e;
  }
  const text = await res.text();
  if (!res.ok) { const e = new Error(`Node-RED login rejected (${res.status})`); e.statusCode = res.status === 400 ? 401 : res.status; e.code = 'auth_failed'; throw e; }
  let j; try { j = JSON.parse(text); } catch (_) { const e = new Error('Node-RED login returned non-JSON'); e.statusCode = 502; e.code = 'bad_upstream'; throw e; }
  if (!j.access_token) { const e = new Error('Node-RED login missing access_token'); e.statusCode = 502; e.code = 'bad_upstream'; throw e; }
  _token = j.access_token;
  return _token;
}

async function token() {
  const { staticToken } = config();
  if (staticToken) return staticToken;
  if (_token) return _token;
  return login();
}

async function api(path, { method = 'GET', query, body, apiVersion } = {}, _retried = false) {
  const { base } = config();
  if (!base) { const e = new Error('NODERED_URL not configured'); e.statusCode = 500; e.code = 'config_error'; throw e; }
  const tok = await token();

  let url = base + path;
  if (query && Object.keys(query).length) {
    const usp = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v === undefined || v === null || v === '') continue;
      usp.append(k, String(v));
    }
    const qs = usp.toString();
    if (qs) url += (url.includes('?') ? '&' : '?') + qs;
  }

  const headers = { 'Accept': 'application/json' };
  if (tok) headers['Authorization'] = 'Bearer ' + tok;
  if (apiVersion) headers['Node-RED-API-Version'] = apiVersion;
  const opts = { method, headers };
  if (body !== undefined) { headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }

  let res;
  try {
    res = await fetch(url, opts);
  } catch (err) {
    const e = new Error(`Node-RED request failed: ${err.message}`); e.statusCode = 502; e.code = 'upstream_unreachable'; throw e;
  }

  if (res.status === 401 && !config().staticToken && !_retried) {
    _token = null;
    return api(path, { method, query, body, apiVersion }, true);
  }

  const text = await res.text();
  if (!res.ok) {
    let msg = `Node-RED API error ${res.status}`;
    if (text) { try { const j = JSON.parse(text); if (j.message || j.error) msg = j.message || j.error; } catch (_) { msg = text.slice(0, 300); } }
    const e = new Error(msg); e.statusCode = res.status; e.code = res.status === 401 ? 'auth_failed' : 'upstream_error'; throw e;
  }
  if (!text) return null;
  try { return JSON.parse(text); } catch (_) { return text; }
}

function requireArg(args, name) {
  const v = args[name];
  if (v === undefined || v === null || v === '') { const e = new Error(`Missing required argument: ${name}`); e.statusCode = 400; e.code = 'invalid_argument'; throw e; }
  return v;
}

const tools = [
  {
    name: 'nodered.get_full_flows',
    description: 'Get the complete active flow configuration (all tabs, nodes, config nodes, subflows) with the current revision.',
    input_schema: { type: 'object', required: [], properties: {} },
    required_scope: 'read',
    handler: () => api('/flows', { apiVersion: 'v2' }),
  },
  {
    name: 'nodered.get_flow',
    description: 'Get a single flow (tab) by its id, including its nodes.',
    input_schema: { type: 'object', required: ['id'], properties: { id: { type: 'string', description: 'Flow (tab) id' } } },
    required_scope: 'read',
    handler: (a) => api('/flow/' + encodeURIComponent(requireArg(a, 'id'))),
  },
  {
    name: 'nodered.create_flow',
    description: 'Create a new flow (tab). Provide label and optional nodes array. Returns the new flow id.',
    input_schema: {
      type: 'object',
      required: ['label'],
      properties: {
        label: { type: 'string', description: 'Flow (tab) label' },
        nodes: { type: 'array', description: 'Optional nodes to place in the flow', items: { type: 'object' } },
        configs: { type: 'array', description: 'Optional config nodes', items: { type: 'object' } },
      },
    },
    required_scope: 'write',
    handler: (a) => api('/flow', { method: 'POST', body: { label: requireArg(a, 'label'), nodes: a.nodes || [], configs: a.configs || [] } }),
  },
  {
    name: 'nodered.update_flow',
    description: 'Update (replace) a single flow (tab) by id. Provide the full flow definition (label, nodes, configs).',
    input_schema: {
      type: 'object',
      required: ['id', 'label'],
      properties: {
        id: { type: 'string', description: 'Flow (tab) id' },
        label: { type: 'string', description: 'Flow label' },
        nodes: { type: 'array', description: 'Nodes in the flow', items: { type: 'object' } },
        configs: { type: 'array', description: 'Config nodes', items: { type: 'object' } },
      },
    },
    required_scope: 'write',
    handler: (a) => api('/flow/' + encodeURIComponent(requireArg(a, 'id')), { method: 'PUT', body: { id: a.id, label: requireArg(a, 'label'), nodes: a.nodes || [], configs: a.configs || [] } }),
  },
  {
    name: 'nodered.delete_flow',
    description: 'Delete a flow (tab) by its id.',
    input_schema: { type: 'object', required: ['id'], properties: { id: { type: 'string', description: 'Flow (tab) id' } } },
    required_scope: 'write',
    handler: (a) => api('/flow/' + encodeURIComponent(requireArg(a, 'id')), { method: 'DELETE' }).then(() => ({ deleted: true, id: a.id })),
  },
  {
    name: 'nodered.deploy_full_flows',
    description: 'Deploy a complete flow configuration (REPLACES ALL flows). Pass the full flows array. Use get_full_flows first, merge, then deploy. deploymentType: full | nodes | flows.',
    input_schema: {
      type: 'object',
      required: ['flows'],
      properties: {
        flows: { type: 'array', description: 'Complete flows array (all tabs + nodes + config nodes)', items: { type: 'object' } },
        deploymentType: { type: 'string', description: 'full | nodes | flows (default full)' },
      },
    },
    required_scope: 'write',
    handler: (a) => api('/flows', { method: 'POST', apiVersion: 'v2', body: { flows: requireArg(a, 'flows'), deploymentType: a.deploymentType || 'full' } }),
  },
  {
    name: 'nodered.list_nodes',
    description: 'List all installed node module packages.',
    input_schema: { type: 'object', required: [], properties: {} },
    required_scope: 'read',
    handler: () => api('/nodes'),
  },
  {
    name: 'nodered.get_node_info',
    description: 'Get information about a specific installed node module.',
    input_schema: { type: 'object', required: ['module'], properties: { module: { type: 'string', description: 'Node module name, e.g. node-red-node-email' } } },
    required_scope: 'read',
    handler: (a) => api('/nodes/' + encodeURIComponent(requireArg(a, 'module'))),
  },
  {
    name: 'nodered.install_node',
    description: 'Install a node module package by name from the registry.',
    input_schema: { type: 'object', required: ['module'], properties: { module: { type: 'string', description: 'npm module name, e.g. node-red-contrib-mqtt-broker' } } },
    required_scope: 'write',
    handler: (a) => api('/nodes', { method: 'POST', body: { module: requireArg(a, 'module') } }),
  },
  {
    name: 'nodered.set_node_enabled',
    description: 'Enable or disable an installed node module.',
    input_schema: {
      type: 'object',
      required: ['module', 'enabled'],
      properties: {
        module: { type: 'string', description: 'Node module name' },
        enabled: { type: 'boolean', description: 'true to enable, false to disable' },
      },
    },
    required_scope: 'write',
    handler: (a) => api('/nodes/' + encodeURIComponent(requireArg(a, 'module')), { method: 'PUT', body: { enabled: requireArg(a, 'enabled') } }),
  },
  {
    name: 'nodered.remove_node',
    description: 'Uninstall a node module package.',
    input_schema: { type: 'object', required: ['module'], properties: { module: { type: 'string', description: 'Node module name' } } },
    required_scope: 'write',
    handler: (a) => api('/nodes/' + encodeURIComponent(requireArg(a, 'module')), { method: 'DELETE' }).then(() => ({ removed: true, module: a.module })),
  },
  {
    name: 'nodered.get_settings',
    description: 'Get the runtime settings exposed by the Node-RED Admin API.',
    input_schema: { type: 'object', required: [], properties: {} },
    required_scope: 'read',
    handler: () => api('/settings'),
  },
  {
    name: 'nodered.get_diagnostics',
    description: 'Get runtime diagnostics (version, platform, memory, module list).',
    input_schema: { type: 'object', required: [], properties: {} },
    required_scope: 'read',
    handler: () => api('/diagnostics'),
  },
  {
    name: 'nodered.get_global_context',
    description: 'Read global context variables (shared state accessible to all flows).',
    input_schema: {
      type: 'object',
      required: [],
      properties: { store: { type: 'string', description: 'Optional context store name' } },
    },
    required_scope: 'read',
    handler: (a) => api('/context/global', { query: { store: a.store } }),
  },
  {
    name: 'nodered.get_node_context',
    description: 'Read the context variables of a specific node by its node id.',
    input_schema: {
      type: 'object',
      required: ['nodeId'],
      properties: {
        nodeId: { type: 'string', description: 'Node id' },
        store: { type: 'string', description: 'Optional context store name' },
      },
    },
    required_scope: 'read',
    handler: (a) => api('/context/node/' + encodeURIComponent(requireArg(a, 'nodeId')), { query: { store: a.store } }),
  },
  {
    name: 'nodered.inject',
    description: 'Manually trigger an inject node by its node id (fires the flow it starts).',
    input_schema: { type: 'object', required: ['nodeId'], properties: { nodeId: { type: 'string', description: 'Inject node id' } } },
    required_scope: 'write',
    handler: (a) => api('/inject/' + encodeURIComponent(requireArg(a, 'nodeId')), { method: 'POST', body: {} }).then(() => ({ injected: true, nodeId: a.nodeId })),
  },
];

function loadPro(list) {
  if (EDITION !== 'pro') return list;
  return list;
}

const allTools = loadPro(tools.slice());

function buildManifest() {
  return {
    protocol: 'servio/1.0',
    name: 'Node-RED AI Connect',
    version: '1.0.0',
    edition: EDITION,
    tools: allTools.map((t) => ({
      name: t.name,
      description: t.description,
      input_schema: t.input_schema,
      required_scope: t.required_scope,
    })),
  };
}

function createApp() {
  const app = express();
  app.use(express.json({ limit: '4mb' }));

  app.get('/health', (req, res) => res.json({ ok: true, tools: allTools.length }));
  app.get('/api/aiconnect-manifest', (req, res) => res.json(buildManifest()));

  app.post('/api/aiconnect-tools/:name', async (req, res) => {
    const tool = allTools.find((t) => t.name === req.params.name);
    if (!tool) return res.status(404).json({ success: false, code: 'tool_not_found', error: `Unknown tool: ${req.params.name}` });
    try {
      const data = await tool.handler(req.body || {});
      res.json({ success: true, data });
    } catch (err) {
      const status = err.statusCode || 500;
      res.status(status).json({ success: false, code: err.code || 'error', error: err.message || 'Internal error' });
    }
  });

  return app;
}

if (require.main === module) {
  const port = process.env.PORT || 3381;
  createApp().listen(port, () => {
    // eslint-disable-next-line no-console
    console.log(`Node-RED AI Connect sidecar listening on :${port} (edition=${EDITION}, tools=${allTools.length})`);
  });
}

module.exports = { createApp, buildManifest, allTools, tools };

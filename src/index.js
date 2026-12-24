'use strict';
/**
 * Node-RED AI Connect - Servio sidecar for Node-RED (flow-based automation / IoT wiring), over its admin HTTP API (4.x).
 *
 * 2.0.0 is a rewrite (Deep Research round, 2026-12-24). 1.x had no inbound auth (anyone who reached the port could use Node-RED's admin login: read every flow, deploy flows, install node modules, fire inject nodes),
 * listened on 0.0.0.0, returned raw answers (function code with secrets, context values) and kept create / update / delete / deploy / install / remove / inject in the free package. Now:
 *   - inbound: OAuth 2 + PKCE, scope check, per-user rate limit, 127.0.0.1 bind (servio-sidecar-kit 1.2.0, vendored in src/lib);
 *   - upstream: src/services/noderedApi.js - logs in with scope READ, proves with a harmless probe that the token cannot write (fail closed), GET only to a fixed allow-list, final URL re-checked, timeouts, size caps,
 *     operator hide-list (flow tabs / nodes), redaction (code, URLs, descriptions), context values never returned;
 *   - core = 17 READ tools (src/tools.js). Flow create / update / delete / deploy, node module install / remove / enable, inject: Pro. No tool takes a URL.
 * Run: NODERED_URL=... NODERED_USERNAME=... NODERED_PASSWORD=... [NODERED_HIDDEN_FLOWS=HR*] [NODERED_HIDDEN_NODES=id1,id2] SERVIO_PUBLIC_URL=https://... SERVIO_USERS_FILE=... node src/index.js   (listens on 127.0.0.1:${PORT:-3381})
 */
const express = require('express');
const { createServio, listen } = require('./lib/servio-sidecar-kit');
const { createClient } = require('./services/noderedApi');
const { tools } = require('./tools');

const PORT = 3381;

function createApp(opts = {}) {
  const api = opts.api || createClient(opts.upstreamEnv || process.env);
  const servio = createServio({
    slug: 'nodered-ai-connect',
    name: 'Node-RED AI Connect',
    version: require('../package.json').version,
    description: 'Node-RED flows (tabs, nodes, subflows, config nodes, HTTP endpoints, external connections, installed modules, runtime health) as read-only Servio tools',
    tools: tools(api),
    port: PORT,
    env: opts.env,
    dataDir: opts.dataDir,
    users: opts.users,
    clients: opts.clients,
    execute: async (tool, params) => tool.handler(params || {}),
  });
  return servio.mount(express(), express);
}

if (require.main === module) {
  listen(createApp(), { port: Number(process.env.PORT || PORT), label: 'Node-RED AI Connect' });
}

module.exports = { createApp };

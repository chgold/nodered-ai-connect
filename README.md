# Node-RED AI Connect (2.0.0)

Servio sidecar that lets an AI agent (goldnat, Claude, ChatGPT ...) **read** a self-hosted [Node-RED](https://nodered.org) (4.x) through its admin HTTP API.
Free core = **17 read-only tools** (`nodered.*`): server info and runtime diagnostics, flow tabs, one flow, one node, find nodes, subflows, config nodes, groups, statistics, disabled nodes, HTTP endpoints exposed, external connections, installed node modules, global / flow context **key names**.
Creating, updating, deleting and deploying flows, installing / removing / enabling node modules and firing inject nodes belong to the Pro package (user confirmation needed there).

## Security
- Inbound: OAuth 2 + PKCE and a scope check (servio-sidecar-kit 1.2.0), per-user rate limit, binds `127.0.0.1` (put a TLS reverse proxy in front).
- **Read-only by Node-RED itself, and proven.** The sidecar logs in (`POST /auth/token`, password grant) and ALWAYS asks for `scope=read`: even an administrator password then gets a token that cannot write (verified on 4.1.20). Before the first tool call and every 60 s it sends ONE harmless probe, `DELETE /flow/<id that cannot exist>`: a read token answers 401 / 403, a write token 404. Anything else, a user with permission `*`, or a missing login while Node-RED needs one makes every tool answer `unsafe_credential` (503) - fail closed; `getMyProfile` says why. Create a Node-RED user with permissions `read` for the sidecar:
```js
adminAuth: { type: 'credentials', users: [ { username: 'aiconnect', password: '<bcrypt hash>', permissions: 'read' } ] }
```
  Without `adminAuth` the whole admin API is open; the sidecar then relies on its GET-only allow-list (said in `getMyProfile`).
- Upstream: GET only to a fixed allow-list of 9 read shapes, plus the login POST and that one probe; final URL re-checked, redirects refused, answers size-capped, timeouts. No tool takes a URL.
- **Isolation:** Node-RED has no per-flow access control, so the operator hide-list is the guard: `NODERED_HIDDEN_FLOWS` (tab / subflow ids or labels, trailing `*` = prefix) and `NODERED_HIDDEN_NODES` (node ids, e.g. a config node). Hidden tabs, their nodes, hidden config nodes and links / broker references to them vanish from every list, count and statistic; by id they answer 404 like a missing one.
- **Redaction:** function / template code is NOT returned unless the operator sets `NODERED_SHOW_CODE=1` (then secrets and quoted token-like literals are redacted and the text is cut); URLs lose userinfo and query string; fields named like a secret are blanked; descriptions and names pass the redactor (e-mails and IPs by default). Context VALUES, credentials, the flows revision hash, library, projects, logs and websockets are never returned.

## Run
```
NODERED_URL=http://127.0.0.1:1880 NODERED_USERNAME=aiconnect NODERED_PASSWORD=... [NODERED_HIDDEN_FLOWS=HR*] [NODERED_HIDDEN_NODES=cfg1] [NODERED_SHOW_CODE=1] SERVIO_PUBLIC_URL=https://your-host/sidecars/nodered-ai-connect SERVIO_USERS_FILE=users.json node src/index.js
```
Listens on `127.0.0.1:3381`. `npm test` runs the unit tests against a fake Node-RED.

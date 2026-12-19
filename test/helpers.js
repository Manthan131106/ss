'use strict';
// Test helpers: start the app on a free port with a fake clock and an in-memory log.
const { createApp } = require('../src/app');

const START = Date.parse('2026-12-01T09:00:00Z');

async function startApp(options = {}) {
  let clock = START;
  const logs = [];
  const app = createApp({ now: () => clock, log: (entry) => logs.push(entry), ...options });
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const base = `http://127.0.0.1:${server.address().port}`;

  async function request(path, { method = 'GET', json, body, cookie, headers = {} } = {}) {
    const h = { ...headers };
    if (cookie) h.cookie = cookie;
    let payload = body;
    if (json !== undefined) {
      h['content-type'] = 'application/json';
      payload = JSON.stringify(json);
    }
    const res = await fetch(base + path, { method, headers: h, body: payload, redirect: 'manual' });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
    return { status: res.status, headers: res.headers, text, data, cookies: res.headers.getSetCookie() };
  }

  return {
    base,
    logs,
    request,
    store: app.locals.store,
    advance(minutes) {
      clock += minutes * 60 * 1000;
    },
    async close() {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    },
  };
}

// The session cookie is called sid (or __Host-sid if you add the cookie prefix).
function sessionCookie(res) {
  const line = res.cookies.find((c) => /^(__Host-)?sid=/.test(c));
  if (!line) return null;
  const [pair, ...attrs] = line.split(';').map((s) => s.trim());
  const eq = pair.indexOf('=');
  return { name: pair.slice(0, eq), value: pair.slice(eq + 1), attrs, line, header: pair };
}

function findAccount(store, email) {
  for (const record of store.users.values()) {
    if (record && String(record.email).toLowerCase() === email.toLowerCase()) return record;
  }
  return null;
}

const USER = { email: 'asha.rao@example.com', name: 'Asha Rao', password: 'lantern-mango-river-58' };

function register(app, user = USER) {
  return app.request('/api/register', { method: 'POST', json: user });
}

async function login(app, email = USER.email, password = USER.password, cookie) {
  const res = await app.request('/api/login', { method: 'POST', json: { email, password }, cookie });
  return { res, sid: sessionCookie(res) };
}

module.exports = { startApp, sessionCookie, findAccount, register, login, USER };

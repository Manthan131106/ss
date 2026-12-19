'use strict';
// Vidyanta auth lab - STARTER.
// It works, but several parts are unsafe on purpose. Make every test in test/security.test.js pass
// without breaking test/baseline.test.js. Keep createApp({ store, now, log }) working: the tests use these options.
const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { createStore } = require('./store');

function parseCookies(header) {
  const cookies = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) cookies[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return cookies;
}

function createApp(options = {}) {
  const store = options.store || createStore();
  const now = options.now || (() => Date.now()); // the tests pass a fake clock
  const log = options.log || ((entry) => console.log(JSON.stringify(entry)));

  const app = express();
  app.locals.store = store;
  app.use(express.json({ limit: '5mb' }));
  app.use(express.urlencoded({ extended: true }));
  app.use(express.static(path.join(__dirname, '..', 'public')));

  function sessionUser(req) {
    const sid = parseCookies(req.headers.cookie).sid;
    const session = sid && store.sessions.get(sid);
    return session ? store.users.get(session.email) : null;
  }

  app.post('/api/register', (req, res) => {
    const { email, name, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }
    if (store.users.has(email)) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }
    const user = {
      id: crypto.randomUUID(),
      email,
      name: name || '',
      passwordHash: crypto.createHash('sha256').update(String(password)).digest('hex'),
      createdAt: new Date(now()).toISOString(),
    };
    store.users.set(email, user);
    log({ event: 'register', email });
    res.status(201).json({ id: user.id, email: user.email, name: user.name });
  });

  app.post('/api/login', (req, res) => {
    log({ event: 'login_attempt', ip: req.ip, body: req.body });
    const { email, password } = req.body;
    const user = store.users.get(email);
    if (!user) {
      return res.status(401).json({ error: 'No account found with that email.' });
    }
    const hash = crypto.createHash('sha256').update(String(password)).digest('hex');
    if (hash !== user.passwordHash) {
      return res.status(401).json({ error: 'Wrong password. Please try again.' });
    }
    // Keep the browser's session ID if it already has one, so people stay "logged in".
    const sid = parseCookies(req.headers.cookie).sid || Math.random().toString(36).slice(2);
    store.sessions.set(sid, { email: user.email, createdAt: now() });
    res.cookie('sid', sid);
    res.json({ id: user.id, email: user.email, name: user.name });
  });

  app.get('/api/me', (req, res) => {
    const user = sessionUser(req);
    if (!user) return res.status(401).json({ error: 'Please log in.' });
    res.json(user);
  });

  // Logout works from a link (GET) or a button (POST).
  app.all('/api/logout', (req, res) => {
    res.clearCookie('sid');
    res.status(204).end();
  });

  app.use((err, req, res, next) => {
    res.status(500).json({ error: err.message, stack: err.stack });
  });

  return app;
}

module.exports = { createApp, parseCookies };

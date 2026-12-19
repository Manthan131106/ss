'use strict';
// Vidyanta auth lab - HARDENED.
// Keep createApp({ store, now, log }) working: the tests use these options.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { promisify } = require('node:util');
const express = require('express');
const { createStore } = require('./store');

const scryptAsync = promisify(crypto.scrypt);

const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1, maxmem: 32 * 1024 * 1024 };
const HASH_KEY_LEN = 64;
const EMAIL_MAX_LEN = 254;
const PASSWORD_MIN_LEN = 12;
const PASSWORD_MAX_LEN = 128;
const NAME_MAX_LEN = 100;
const EMAIL_REGEX = /^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/i;

function loadCommonPasswords() {
  const filePath = path.join(__dirname, '..', 'data', 'common-passwords.txt');
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  const set = new Set();
  for (const line of lines) {
    const trimmed = line.trim().toLowerCase();
    if (trimmed && !trimmed.startsWith('#')) {
      set.add(trimmed);
    }
  }
  return set;
}

const COMMON_PASSWORDS = loadCommonPasswords();

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scryptAsync(password, salt, HASH_KEY_LEN, SCRYPT_PARAMS);
  return [
    'scrypt',
    SCRYPT_PARAMS.N,
    SCRYPT_PARAMS.r,
    SCRYPT_PARAMS.p,
    salt.toString('base64'),
    derived.toString('base64'),
  ].join('$');
}

async function verifyPassword(password, storedHash) {
  if (typeof password !== 'string' || typeof storedHash !== 'string') return false;
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const N = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (!Number.isInteger(N) || !Number.isInteger(r) || !Number.isInteger(p)) return false;
  const salt = Buffer.from(parts[4], 'base64');
  const expected = Buffer.from(parts[5], 'base64');
  if (salt.length === 0 || expected.length === 0) return false;
  const derived = await scryptAsync(password, salt, expected.length, {
    N,
    r,
    p,
    maxmem: 32 * 1024 * 1024,
  });
  return derived.length === expected.length && crypto.timingSafeEqual(derived, expected);
}

// Constant-time dummy hash generated synchronously at startup for unknown-email timing balance
const DUMMY_SALT = crypto.randomBytes(16);
const DUMMY_HASH = [
  'scrypt',
  SCRYPT_PARAMS.N,
  SCRYPT_PARAMS.r,
  SCRYPT_PARAMS.p,
  DUMMY_SALT.toString('base64'),
  crypto.scryptSync('dummy-timing-balance-password', DUMMY_SALT, HASH_KEY_LEN, SCRYPT_PARAMS).toString('base64'),
].join('$');

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function isValidEmail(email) {
  if (typeof email !== 'string') return false;
  const normalized = normalizeEmail(email);
  if (normalized.length === 0 || normalized.length > EMAIL_MAX_LEN) return false;
  const atIndex = normalized.indexOf('@');
  if (atIndex <= 0 || atIndex > 64) return false;
  return EMAIL_REGEX.test(normalized);
}

function validatePassword(password) {
  if (typeof password !== 'string') {
    return 'Password must be text.';
  }
  if (password.length < PASSWORD_MIN_LEN || password.length > PASSWORD_MAX_LEN) {
    return `Password must be between ${PASSWORD_MIN_LEN} and ${PASSWORD_MAX_LEN} characters.`;
  }
  if (COMMON_PASSWORDS.has(password.toLowerCase())) {
    return 'Password is too common. Please choose a stronger passphrase.';
  }
  return null;
}

function parseCookies(header) {
  const cookies = {};
  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) {
      const key = part.slice(0, i).trim();
      const rawVal = part.slice(i + 1).trim();
      try {
        cookies[key] = decodeURIComponent(rawVal);
      } catch {
        cookies[key] = rawVal;
      }
    }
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

  app.post('/api/register', async (req, res, next) => {
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : {};
      const { email, name, password } = body;
      if (!isValidEmail(email)) {
        return res.status(400).json({ error: 'Please enter a valid email address (max 254 characters).' });
      }
      const passwordError = validatePassword(password);
      if (passwordError) {
        return res.status(400).json({ error: passwordError });
      }
      if (name !== undefined && typeof name !== 'string') {
        return res.status(400).json({ error: 'Name must be text.' });
      }
      const cleanName = typeof name === 'string' ? name.trim() : '';
      if (cleanName.length > NAME_MAX_LEN) {
        return res.status(400).json({ error: `Name must be at most ${NAME_MAX_LEN} characters.` });
      }

      const normalizedEmail = normalizeEmail(email);
      if (store.users.has(normalizedEmail)) {
        return res.status(409).json({ error: 'An account with this email already exists.' });
      }

      const passwordHash = await hashPassword(password);
      const user = {
        id: crypto.randomUUID(),
        email: normalizedEmail,
        name: cleanName,
        passwordHash,
        createdAt: new Date(now()).toISOString(),
      };
      store.users.set(normalizedEmail, user);
      log({ event: 'register', ts: new Date(now()).toISOString(), email: normalizedEmail, ip: req.ip });
      return res.status(201).json({ id: user.id, email: user.email, name: user.name });
    } catch (err) {
      return next(err);
    }
  });

  app.post('/api/login', async (req, res, next) => {
    try {
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : null;
      const email = body && body.email;
      const password = body && body.password;
      if (typeof email !== 'string' || typeof password !== 'string' || email.trim() === '' || password.length === 0) {
        return res.status(400).json({ error: 'Email and password must be non-empty text.' });
      }

      const normalizedEmail = normalizeEmail(email);
      const user = store.users.get(normalizedEmail);
      const valid = await verifyPassword(password, user ? user.passwordHash : DUMMY_HASH);
      if (!user || !valid) {
        return res.status(401).json({ error: 'Invalid email or password.' });
      }

      // Keep the browser's session ID if it already has one, so people stay "logged in".
      const sid = parseCookies(req.headers.cookie).sid || Math.random().toString(36).slice(2);
      store.sessions.set(sid, { email: user.email, createdAt: now() });
      res.cookie('sid', sid);
      return res.json({ id: user.id, email: user.email, name: user.name });
    } catch (err) {
      return next(err);
    }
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

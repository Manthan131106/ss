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
const RATE_WINDOW_MS = 15 * 60 * 1000;
const ACCOUNT_FAILURE_LIMIT = 5;
const IP_FAILURE_LIMIT = 20;
const IDLE_TIMEOUT_MS = 30 * 60 * 1000;
const ABSOLUTE_TIMEOUT_MS = 8 * 60 * 60 * 1000;
const SESSION_COOKIE_NAME = 'sid';
const SESSION_COOKIE_OPTIONS = {
  httpOnly: true,
  secure: true,
  sameSite: 'strict',
  path: '/',
};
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

function getRecentFailures(map, key, currentTime) {
  const timestamps = map.get(key);
  if (!timestamps || timestamps.length === 0) return [];
  const cutoff = currentTime - RATE_WINDOW_MS;
  const recent = timestamps.filter((ts) => ts > cutoff);
  if (recent.length === 0) {
    map.delete(key);
  } else if (recent.length !== timestamps.length) {
    map.set(key, recent);
  }
  return recent;
}

function recordFailure(map, key, currentTime) {
  const recent = getRecentFailures(map, key, currentTime);
  recent.push(currentTime);
  map.set(key, recent);
}

function retryAfterSeconds(recent, currentTime) {
  const oldest = recent[0];
  return Math.max(1, Math.ceil((oldest + RATE_WINDOW_MS - currentTime) / 1000));
}

function requireJson(req, res, next) {
  if (!req.is('application/json')) {
    return res.status(415).json({ error: 'Content-Type must be application/json.' });
  }
  return next();
}

function createApp(options = {}) {
  const store = options.store || createStore();
  const now = options.now || (() => Date.now()); // the tests pass a fake clock
  const log = options.log || ((entry) => console.log(JSON.stringify(entry)));
  const accountFailures = new Map();
  const ipFailures = new Map();

  const app = express();
  app.disable('x-powered-by');
  app.locals.store = store;
  app.use((req, res, next) => {
    res.set('X-Content-Type-Options', 'nosniff');
    next();
  });
  app.use(['/api/register', '/api/login'], requireJson);
  app.use(express.json({ limit: '10kb' }));
  app.use(express.static(path.join(__dirname, '..', 'public')));

  function sessionUser(req) {
    const sid = parseCookies(req.headers.cookie)[SESSION_COOKIE_NAME];
    if (!sid) return null;
    const session = store.sessions.get(sid);
    if (!session) return null;
    const currentTime = now();
    if (
      currentTime - session.createdAt >= ABSOLUTE_TIMEOUT_MS ||
      currentTime - session.lastSeen >= IDLE_TIMEOUT_MS
    ) {
      store.sessions.delete(sid);
      return null;
    }
    session.lastSeen = currentTime;
    return store.users.get(session.email) || null;
  }

  app.post('/api/register', async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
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
      const currentTime = now();
      const user = {
        id: crypto.randomUUID(),
        email: normalizedEmail,
        name: cleanName,
        passwordHash,
        createdAt: new Date(currentTime).toISOString(),
      };
      store.users.set(normalizedEmail, user);
      log({ event: 'register', ts: new Date(currentTime).toISOString(), email: normalizedEmail, ip: req.ip || 'unknown' });
      return res.status(201).json({ id: user.id, email: user.email, name: user.name });
    } catch (err) {
      return next(err);
    }
  });

  app.post('/api/login', async (req, res, next) => {
    try {
      res.set('Cache-Control', 'no-store');
      const body = req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : null;
      const email = body && body.email;
      const password = body && body.password;
      if (typeof email !== 'string' || typeof password !== 'string' || email.trim() === '' || password.length === 0) {
        return res.status(400).json({ error: 'Email and password must be non-empty text.' });
      }

      const currentTime = now();
      const normalizedEmail = normalizeEmail(email);
      const clientIp = req.ip || 'unknown';

      const accountRecent = getRecentFailures(accountFailures, normalizedEmail, currentTime);
      const ipRecent = getRecentFailures(ipFailures, clientIp, currentTime);
      const accountBlocked = accountRecent.length >= ACCOUNT_FAILURE_LIMIT;
      const ipBlocked = ipRecent.length >= IP_FAILURE_LIMIT;
      if (accountBlocked || ipBlocked) {
        const waitSeconds = Math.max(
          accountBlocked ? retryAfterSeconds(accountRecent, currentTime) : 0,
          ipBlocked ? retryAfterSeconds(ipRecent, currentTime) : 0
        );
        res.set('Retry-After', String(waitSeconds));
        log({ event: 'login_blocked', ts: new Date(currentTime).toISOString(), email: normalizedEmail, ip: clientIp });
        return res.status(429).json({ error: 'Too many attempts. Try again later.' });
      }

      const user = store.users.get(normalizedEmail);
      const valid = await verifyPassword(password, user ? user.passwordHash : DUMMY_HASH);
      if (!user || !valid) {
        recordFailure(accountFailures, normalizedEmail, currentTime);
        recordFailure(ipFailures, clientIp, currentTime);
        log({ event: 'login_failure', ts: new Date(currentTime).toISOString(), email: normalizedEmail, ip: clientIp });
        return res.status(401).json({ error: 'Invalid email or password.' });
      }

      accountFailures.delete(normalizedEmail);

      // Rotate session ID on every login to prevent session fixation
      const existingSid = parseCookies(req.headers.cookie)[SESSION_COOKIE_NAME];
      if (existingSid) {
        store.sessions.delete(existingSid);
      }
      const sid = crypto.randomBytes(32).toString('base64url');
      store.sessions.set(sid, { email: user.email, createdAt: currentTime, lastSeen: currentTime });
      res.cookie(SESSION_COOKIE_NAME, sid, SESSION_COOKIE_OPTIONS);
      log({ event: 'login_success', ts: new Date(currentTime).toISOString(), email: user.email, ip: clientIp });
      return res.json({ id: user.id, email: user.email, name: user.name });
    } catch (err) {
      return next(err);
    }
  });

  app.get('/api/me', (req, res) => {
    res.set('Cache-Control', 'no-store');
    const user = sessionUser(req);
    if (!user) return res.status(401).json({ error: 'Please log in.' });
    return res.json({
      id: user.id,
      email: user.email,
      name: user.name,
      createdAt: user.createdAt,
    });
  });

  app.post('/api/logout', (req, res) => {
    res.set('Cache-Control', 'no-store');
    const sid = parseCookies(req.headers.cookie)[SESSION_COOKIE_NAME];
    if (sid) {
      store.sessions.delete(sid);
    }
    res.clearCookie(SESSION_COOKIE_NAME, SESSION_COOKIE_OPTIONS);
    log({ event: 'logout', ts: new Date(now()).toISOString(), ip: req.ip || 'unknown' });
    return res.status(204).end();
  });

  app.use((err, req, res, next) => {
    if (err && (err.type === 'entity.too.large' || err.status === 413)) {
      return res.status(413).json({ error: 'Request body too large.' });
    }
    if (err && (err.type === 'entity.parse.failed' || (err instanceof SyntaxError && err.status === 400))) {
      return res.status(400).json({ error: 'Invalid JSON request body.' });
    }
    return res.status(500).json({ error: 'Internal server error.' });
  });

  return app;
}

module.exports = { createApp, parseCookies };

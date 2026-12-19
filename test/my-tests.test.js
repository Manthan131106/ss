'use strict';
// Optional extension: tests for valid login, brute-force controls and invalid sessions.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp, register, login, USER } = require('./helpers');

async function withApp(t) {
  const app = await startApp();
  t.after(() => app.close());
  return app;
}

test('example: a made-up session cookie is refused', async (t) => {
  const app = await withApp(t);
  await register(app);
  const res = await app.request('/api/me', { cookie: 'sid=made-up-value-the-server-never-issued-000000' });
  assert.equal(res.status, 401);
});

test('valid login: the same email in capitals (ASHA.RAO@EXAMPLE.COM) logs in to the same account', async (t) => {
  const app = await withApp(t);
  const reg = await register(app);
  assert.equal(reg.status, 201);
  const { res, sid } = await login(app, 'ASHA.RAO@EXAMPLE.COM', USER.password);
  assert.equal(res.status, 200);
  assert.ok(sid, 'login with uppercase email should issue a session cookie');
  const me = await app.request('/api/me', { cookie: sid.header });
  assert.equal(me.status, 200);
  assert.equal(me.data.id, reg.data.id);
  assert.equal(me.data.email, USER.email);
});

test('brute force: locking one account does not lock a different account', async (t) => {
  const app = await withApp(t);
  const other = { email: 'ravi.patel@example.com', name: 'Ravi Patel', password: 'cedar-cloud-harbor-91' };
  await register(app);
  await register(app, other);

  for (let i = 1; i <= 5; i++) {
    const { res } = await login(app, USER.email, `wrong-password-${i}`);
    assert.equal(res.status, 401);
  }
  const { res: locked } = await login(app, USER.email, USER.password);
  assert.equal(locked.status, 429);

  const { res: otherRes, sid: otherSid } = await login(app, other.email, other.password);
  assert.equal(otherRes.status, 200);
  assert.ok(otherSid, 'another account should still be able to log in');
});

test('brute force: the failure count starts again after the lock ends', async (t) => {
  const app = await withApp(t);
  await register(app);

  for (let i = 1; i <= 5; i++) {
    assert.equal((await login(app, USER.email, `wrong-first-${i}`)).res.status, 401);
  }
  assert.equal((await login(app, USER.email, USER.password)).res.status, 429);

  app.advance(16);

  // After the 15-minute window expires, the failure counter resets to zero (5 new tries allowed).
  for (let i = 1; i <= 5; i++) {
    const { res } = await login(app, USER.email, `wrong-second-${i}`);
    assert.equal(res.status, 401, `post-expiry failure ${i} should return 401 before locking again`);
  }
  const { res: relocked } = await login(app, USER.email, USER.password);
  assert.equal(relocked.status, 429, '6th failure after expiry should lock again');
});

test('invalid session: a session cookie with one character changed is refused', async (t) => {
  const app = await withApp(t);
  await register(app);
  const { sid } = await login(app);
  assert.ok(sid);

  const first = sid.value[0];
  const replacement = first === 'A' ? 'B' : 'A';
  const tampered = `${sid.name}=${replacement}${sid.value.slice(1)}`;
  const res = await app.request('/api/me', { cookie: tampered });
  assert.equal(res.status, 401);
});

test('invalid session: logging in again after logout gives a new session ID', async (t) => {
  const app = await withApp(t);
  await register(app);

  const first = await login(app);
  assert.equal(first.res.status, 200);
  assert.ok(first.sid);

  const out = await app.request('/api/logout', { method: 'POST', cookie: first.sid.header });
  assert.equal(out.status, 204);

  const second = await login(app);
  assert.equal(second.res.status, 200);
  assert.ok(second.sid);
  assert.notEqual(second.sid.value, first.sid.value);

  assert.equal((await app.request('/api/me', { cookie: first.sid.header })).status, 401);
  assert.equal((await app.request('/api/me', { cookie: second.sid.header })).status, 200);
});

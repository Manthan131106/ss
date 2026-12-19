'use strict';
// Optional extension: your own tests for valid login, brute-force controls and invalid sessions.
// One example is finished. Turn each test.todo into a real test (copy the example's shape).
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp, register } = require('./helpers');

test('example: a made-up session cookie is refused', async (t) => {
  const app = await startApp();
  t.after(() => app.close());
  await register(app);
  const res = await app.request('/api/me', { cookie: 'sid=made-up-value-the-server-never-issued-000000' });
  assert.equal(res.status, 401);
});

test.todo('valid login: the same email in capitals (ASHA.RAO@EXAMPLE.COM) logs in to the same account');
test.todo('brute force: locking one account does not lock a different account');
test.todo('brute force: the failure count starts again after the lock ends');
test.todo('invalid session: a session cookie with one character changed is refused');
test.todo('invalid session: logging in again after logout gives a new session ID');

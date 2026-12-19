'use strict';
// Baseline: the service works. These pass on the starter and must still pass after your fixes.
const test = require('node:test');
const assert = require('node:assert/strict');
const { startApp, register, login, USER } = require('./helpers');

async function withApp(t) {
  const app = await startApp();
  t.after(() => app.close());
  return app;
}

test('B1 register, log in and see your own account', async (t) => {
  const app = await withApp(t);
  assert.equal((await register(app)).status, 201);
  const { res, sid } = await login(app);
  assert.equal(res.status, 200);
  assert.ok(sid, 'login should set a session cookie called sid');
  const me = await app.request('/api/me', { cookie: sid.header });
  assert.equal(me.status, 200);
  assert.equal(me.data.email, USER.email);
});

test('B2 a wrong password is refused with 401', async (t) => {
  const app = await withApp(t);
  await register(app);
  const { res } = await login(app, USER.email, 'not-the-right-password');
  assert.equal(res.status, 401);
});

test('B3 /api/me without a session is refused with 401', async (t) => {
  const app = await withApp(t);
  assert.equal((await app.request('/api/me')).status, 401);
});

test('B4 POST /api/logout answers with a 2xx status', async (t) => {
  const app = await withApp(t);
  await register(app);
  const { sid } = await login(app);
  const res = await app.request('/api/logout', { method: 'POST', cookie: sid.header });
  assert.ok(res.status >= 200 && res.status < 300, `got ${res.status}`);
});

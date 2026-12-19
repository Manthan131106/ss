'use strict';
const { createApp } = require('./app');

const port = Number(process.env.PORT) || 4870;
// 127.0.0.1 only: the lab must never be reachable from other machines.
createApp().listen(port, '127.0.0.1', () => {
  console.log(`Vidyanta auth lab on http://localhost:${port}`);
  console.log('Practice only: use made-up accounts with @example.com emails.');
});

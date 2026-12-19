'use strict';
// In-memory data: everything resets when the server restarts. Fine for a lab; a real service uses a database.
// users:    email -> account record { id, email, name, passwordHash, createdAt }
// sessions: session ID -> session data
function createStore() {
  return { users: new Map(), sessions: new Map() };
}

module.exports = { createStore };

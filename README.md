# Vidyanta auth lab

A small login service for the fictional Vidyanta College student portal. It works, but it was written in a hurry:
passwords, sessions, errors, limits and logging all have weak spots. Your job is to fix them and prove it with tests.

**Practice only.** The lab listens on `127.0.0.1` (your computer only). Use made-up accounts with `@example.com`
emails and never type a real password into it.

## Run it

You need Node.js 20 or newer (22 recommended).

```bash
npm install
npm start          # http://localhost:4870 (a small page to try register, login, "who am I" and logout)
npm test           # baseline + security + your own tests
npm run test:security
```

On the starter you will see the 4 baseline tests pass and the 22 security tests fail. That is expected: each failing
test is one requirement below. Work through them, run the tests after every change, and finish with all green.

Run one test while you work on it:

```bash
node --test --test-name-pattern="S07" test/security.test.js
```

## The requirements

| ID | Area | Requirement | Why it matters |
|---|---|---|---|
| S01 | Passwords | Stored with a slow, salted hash (scrypt, bcrypt or Argon2), never as text or a plain SHA-256/MD5. | A stolen database must not hand over passwords. |
| S02 | Passwords | The same password gives a different stored value for each account (random salt). | Stops precomputed tables and hides which users share a password. |
| S03 | Validation | Register checks the email on the server: text, a valid format, at most 254 characters. | Browser checks are easy to skip; the server is the real gate. |
| S04 | Validation | Register checks the password: text, 12 to 128 characters, not in data/common-passwords.txt (ignore case). | Length and a blocklist stop most guessing; the upper limit protects the hash function. |
| S05 | Validation | Login refuses an email or password that is not text (objects, arrays, numbers) with 400. | Objects like {"$ne": null} are the classic way into code that trusts types. |
| S06 | Errors | An unknown email and a wrong password get exactly the same 401 answer. | Different messages let anyone list which emails have accounts. |
| S07 | Rate limits | Five failed logins for one account within 15 minutes: the next attempts get 429 with Retry-After, even with the right password. It works again after 15 minutes. | Slows password guessing against one account. |
| S08 | Rate limits | Unknown emails are limited exactly like real accounts. | Otherwise the 429 itself reveals which accounts exist. |
| S09 | Rate limits | Twenty failed logins from one IP address within 15 minutes: that address gets 429 for 15 minutes. | Slows password spraying across many accounts. |
| S10 | Sessions | The session cookie has HttpOnly, Secure, SameSite=Strict (or Lax) and Path=/. | Page scripts cannot read it, it never travels over plain HTTP and other sites cannot send it. |
| S11 | Sessions | Session IDs are at least 32 characters from crypto.randomBytes, unique, and never built from user data. | Guessable IDs let attackers skip the password. |
| S12 | Sessions | Every login creates a new session ID and ignores any ID the browser sends. | Stops session fixation (an attacker planting an ID before the victim logs in). |
| S13 | Sessions | Logout is POST only and deletes the session on the server. | Clearing the cookie is not enough: a copied cookie must stop working. |
| S14 | Sessions | A session ends after 30 minutes without use. | Limits the damage of a laptop left open. |
| S15 | Sessions | A session ends 8 hours after login, even if it is in use. | Limits how long a stolen cookie works. |
| S16 | Data | /api/me returns only id, email, name and createdAt. | Never send hashes, salts or internal fields to the browser. |
| S17 | Data | Login and /api/me answers send Cache-Control: no-store. | Shared computers and proxies must not keep account data. |
| S18 | Requests | Login and register accept only JSON (415 Unsupported Media Type for forms). | Plain HTML forms on other sites cannot post JSON, which closes one CSRF route. |
| S19 | Requests | Request bodies over 10 KB get 413. | Huge bodies waste memory and CPU. |
| S20 | Errors | Broken JSON gets 400 with a short message: no stack trace, no file paths. | Stack traces map your code for an attacker. |
| S21 | Logging | Passwords never appear in logs, not even wrong ones. | A mistyped password is usually the real one with one typo. |
| S22 | Logging | login_success, login_failure and login_blocked events are logged with time (ts), email and IP. | Without these events nobody can investigate an attack (that is Task 3). |

## Rules for your changes

- Fix the code in `src/`. Never edit `test/security.test.js` or `test/baseline.test.js` to make a test pass.
- Keep `createApp({ store, now, log })`: the tests pass a fake clock (`now`) and collect log entries (`log`).
  Use `now()` for every time check (expiry, lock windows) instead of `Date.now()`.
- Keep `store.users` as a Map whose values are account records with an `email` field.
- Keep the session cookie name `sid` (or `__Host-sid` if you add the prefix as a stretch goal).
- Only Node's built-in `crypto` is needed. If you prefer `bcrypt` or `argon2`, add it with `npm install` and say why in your note.
- The 415 rule is for `/api/login` and `/api/register`. `POST /api/logout` has no body.

## Where to start

1. `guides/` (one level up in the pack) explains password storage, sessions and cookies, rate limits and test output.
2. Fix passwords first (S01 to S04), then errors and limits (S05 to S09), then sessions (S10 to S17), then the rest.
3. Save the final test output: `npm test > test-output.txt` (or use the GitHub Actions run, see below).
4. Write `SECURITY-NOTE.md` from the template in `templates/`.

## Private-safe repository

This repository may be public, so it must hold nothing private:

- no real names, emails or passwords: test data uses `@example.com`;
- no `.env` files or keys (`.gitignore` already blocks them);
- no copies of other people's code or private data.

`.github/workflows/test.yml` runs `npm test` on GitHub for every push. It stays red until every security test passes:
the move from red to green is good evidence for your reviewer.

Fictional practice material made by EdVyro.

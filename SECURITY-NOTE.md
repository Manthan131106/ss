# Authentication security note

## 1. What the service does

`vidyanta-auth-lab` is a local Express authentication service for the fictional Vidyanta College student portal (`src/server.js` binds strictly to `127.0.0.1:4870`). It exposes four endpoints backed by in-memory `Map` stores (`src/store.js`): `POST /api/register` (account creation), `POST /api/login` (session login), `GET /api/me` (current user profile), and `POST /api/logout` (session termination), alongside a static test UI (`public/`). It retains user records (`id`, normalized `email`, `name`, salted `scrypt` `passwordHash`, `createdAt`) and server-side session records (`email`, `createdAt`, `lastSeen`).

## 2. What was wrong

| Requirement | What the starter did | Why it was risky |
|---|---|---|
| S01 / S02 | Stored passwords as unsalted SHA-256 hex digests | Fast hashes can be cracked offline at billions of guesses per second, and identical passwords produce identical digests |
| S03 / S04 / S05 | Checked only truthiness (`!email \|\| !password`), accepted non-strings/common passwords, and had no length bounds | Attackers could inject non-string query-like objects (`{"$ne": null}`), choose weak breached passwords, or abuse oversized inputs to DoS hashing |
| S06 | Returned `"No account found with that email."` vs `"Wrong password. Please try again."` and skipped hashing on missing users | Different responses and timing let attackers enumerate registered student/faculty emails |
| S07 / S08 / S09 | Had no rate limiting or lockout per account or per IP | Unlimited automated brute-force against one account and password spraying across all portal accounts went unblocked |
| S10 / S11 / S12 | Used `Math.random()` session IDs, reused client-supplied `sid` cookies, and omitted `HttpOnly`, `Secure`, `SameSite`, and `Path` flags | Guessable IDs, session fixation, XSS cookie theft, plaintext leakage, and CSRF were all possible |
| S13 / S14 / S15 | Allowed `GET /api/logout`, cleared only the browser cookie without deleting `store.sessions`, and never expired sessions | Hidden `<img>` links could log users out (CSRF), copied cookies stayed valid indefinitely, and stolen laptops kept access forever |
| S16 / S17 | Returned the entire `user` object (including `passwordHash`) on `/api/me` with no `Cache-Control: no-store` | Leaked password hashes to the client and allowed shared devices/proxies to cache account data |
| S18 / S19 / S20 | Accepted form-encoded bodies (`urlencoded`), allowed 5 MB payloads, and returned `err.message` and `err.stack` on errors | Exposed form-based CSRF, large-body memory exhaustion, and internal file paths/stack traces on malformed JSON |
| S21 / S22 | Logged `req.body` (including raw passwords) on `login_attempt` and lacked structured auth outcome events | Exposed user passwords (and typos near real passwords) in logs while missing `login_success`, `login_failure`, and `login_blocked` audit trails |

## 3. What I changed

All application fixes were made inside `src/app.js` while preserving `createApp({ store, now, log })`, the `store.users` `Map`, and leaving `test/baseline.test.js` and `test/security.test.js` untouched:

- **Passwords & timing (`4c1e7df`):** Replaced SHA-256 with `hashPassword` and `verifyPassword` using Node's built-in `crypto.scrypt` (`N=16384, r=8, p=1`, 16-byte random salt, 64-byte key) and `crypto.timingSafeEqual`. Added a startup `DUMMY_HASH` verification path when an email is unknown so timing stays uniform.
- **Validation (`4c1e7df`):** Added `isValidEmail`, `normalizeEmail`, and `validatePassword` in `src/app.js`. Registration enforces text email (`<= 254` chars, dot-separated domain), text name (`<= 100` chars), and text password (`12`–`128` chars, checked case-insensitively against `data/common-passwords.txt`). Login enforces non-empty string `email` and `password` (`400` otherwise).
- **Generic errors, rate limits & logging (`8d15264`):** Unified `401` errors to `"Invalid email or password."`. Implemented sliding 15-minute failure windows (`getRecentFailures`, `recordFailure`, `retryAfterSeconds`) using injected `now()` (`5` failures per normalized email real or unknown; `20` failures per `req.ip`), returning `429` with `Retry-After` without running password verification. Replaced `login_attempt` body logging with password-free structured events (`register`, `login_success`, `login_failure`, `login_blocked`, `logout`) containing UTC ISO `ts`, `email` (where applicable), and `ip`.
- **Sessions, cookies, requests & errors (`d5cfc2e`):** Updated `POST /api/login` to delete any pre-existing `sid` and issue a fresh 256-bit `crypto.randomBytes(32).toString('base64url')` cookie with `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`. Restricted logout to `app.post('/api/logout')` and deleted the server-side session from `store.sessions`. Enforced `30`-minute idle (`lastSeen`) and `8`-hour absolute (`createdAt`) timeouts inside `sessionUser` via `now()`. Scoped `/api/me` output to `{ id, email, name, createdAt }`, added `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, added `requireJson` (`415`) on `/api/register` and `/api/login`, lowered `express.json` limit to `10kb` (`413`), removed `express.urlencoded`, disabled `x-powered-by`, and replaced stack-trace error output with generic JSON messages.
- **Additional tests (`1e5db30`):** Completed all five `test.todo` scenarios in `test/my-tests.test.js`.

## 4. How I verified it

- **Test output before:** [test-output-before.txt](test-output-before.txt) — `5` passed, `22` failed, `5` todo (`32` total).
- **Test output after:** [test-output.txt](test-output.txt) — `32` passed, `0` failed, `0` todo (`4` baseline + `22` security + `6` custom tests).
- **GitHub Actions workflow:** [.github/workflows/test.yml](.github/workflows/test.yml) runs `npm test` on Node.js `22` on push and pull request (`https://github.com/Manthan131106/ss/actions`).
- **Extra tests written in `test/my-tests.test.js`:**
  - `valid login: the same email in capitals (ASHA.RAO@EXAMPLE.COM) logs in to the same account`
  - `brute force: locking one account does not lock a different account`
  - `brute force: the failure count starts again after the lock ends`
  - `invalid session: a session cookie with one character changed is refused`
  - `invalid session: logging in again after logout gives a new session ID`

## 5. Trade-offs and choices

- **Lockout abuse vs. brute force:** Locking an account for 15 minutes after 5 failures prevents rapid guessing without permanently locking out legitimate users, though an attacker who knows an email can trigger a temporary 15-minute denial of service. Keeping the window short (15 minutes), clearing account failures upon a valid login, and pairing it with a 20-failure IP limit limits disruption; production would add progressive delays or risk-based step-up challenges rather than hard locks.
- **Shared campus IP addresses:** A 20-failure/15-minute per-IP threshold slows multi-account spraying in this single-server lab, but could block legitimate students behind a shared college NAT/Wi-Fi gateway during peak periods (as seen in Task 3). In production, `trust proxy` must be tightly scoped to the college's reverse proxy, with higher or behavior-weighted IP thresholds.
- **Registration email uniqueness (`409`):** `POST /api/register` keeps the starter's `409 Conflict` response when an email is already registered so real students get immediate feedback. This does allow registration-time email enumeration; an internet-facing portal should either send an out-of-band verification email with a generic `202` screen response or protect registration with rate limiting and bot controls.
- **`scrypt` choice and parameters:** I used Node's built-in `crypto.scrypt` (`N=16384, r=8, p=1`, 16-byte salt, 64-byte key) to avoid external native dependencies and keep tests fast (`~6s` total). For production, parameters should be tuned to current OWASP Password Storage Cheat Sheet targets (e.g., Argon2id or higher `scrypt` cost with appropriate `maxmem`) on target server hardware.

## 6. What is still missing before real use

- **TLS & transport security:** Terminate HTTPS in front of Express with TLS 1.2/1.3 and `Strict-Transport-Security` (HSTS), as `Secure` cookies require HTTPS outside `localhost`.
- **Persistent shared stores:** Move `store.users`, `store.sessions`, and failure counters out of process memory into PostgreSQL and Redis so restarts do not wipe sessions or bypass rate limits.
- **Account lifecycle & MFA:** Add verified email ownership on registration, secure time-limited password reset tokens, and TOTP multi-factor authentication (especially for faculty and admins).
- **Larger breached-password corpus & alerting:** Replace the 66-entry `data/common-passwords.txt` sample with a full breached-password check (e.g., k-anonymity Pwned Passwords or bloom filter), ship structured logs off-host, and alert on `login_blocked` spikes.

## 7. Data and privacy

All test users, emails, and passwords in code, tests, and logs use fictional `@example.com` addresses and synthetic passphrases (`lantern-mango-river-58`, `cedar-river-lantern-42`, etc.). No real personal data, real credentials, `.env` files, or `node_modules` directories are committed (`.gitignore` excludes `.env`, `.env.*`, `*.log`, and `node_modules/`).

# Identity and tokens: C18, C17, C8, A8, A4, A3, A2, A6, A13, A14, A15, A20

First advice, always: use a maintained auth provider or library with its defaults, and do not hand-write sessions, JWTs, SAML or crypto. Most flaws here come from custom code, or from turning a default off.

## C18 Authentication bypass
**Risk:** getting in without credentials.
**Find:** checks only in the browser (`if (!user) redirect`), or only in middleware; middleware matchers that miss routes (`/API/admin`, trailing slash, locale prefix, new folders); `try { verify } catch { next() }`; `jwt.decode` used as verification; Supabase `getSession()` trusted on the server; backdoors such as `if (process.env.NODE_ENV !== "production")`, `?admin=true`, a master password or a test OTP `000000`; default accounts; `SKIP_AUTH` flags; reset flows that take the email from the request rather than the token.
**Fix:** verify identity on the server, next to the data, on every request. Middleware is for convenience redirects. Next.js middleware has been bypassed more than once (CVE-2025-29927 in 2025, another advisory in December 2026), so an app relying on it alone was open each time. Errors deny access. Delete backdoors rather than gating them.
**Prove:** call each protected route with no session, an expired one, a tampered one and odd path spellings: all refused.

## C17 Privilege escalation
**Risk:** an ordinary user becomes admin, or reaches another customer's workspace.
**Find:** where the role is *stored* and who can *write* it: Supabase `user_metadata` (user-editable) used in place of `app_metadata`; a `role` column on a row the user can update; a role in the signup body; `isAdmin` from the client; tenant ID taken from a header or the URL; invite links that let the user choose a role; admin routes that check login but not role.
**Fix:** roles live where only the server writes. One `requireRole("admin")` on every admin action, server-side. Resolve the tenant from membership in the database. An inviter cannot grant more than they hold. Re-check the role from the database for sensitive actions, since a JWT keeps the old role until it expires. Log role changes.
**Prove:** a normal user calls each admin route directly and gets 403; writing their own role fails; a demoted admin loses access.

## C8 Session hijacking
**Risk:** a stolen session is a stolen account, without the password or 2FA.
**Find:** tokens in `localStorage` (any XSS reads them); cookies lacking `HttpOnly`, `Secure`, `SameSite`; tokens in URLs or logs; the same session ID before and after login; logout that only clears the browser; sessions that never expire; password change that leaves others logged in.
**Fix:** cookie `__Host-session` with `HttpOnly; Secure; SameSite=Lax; Path=/`. New session ID at login and at any privilege change. Server-side revocation, an idle and an absolute timeout, "log out everywhere", and all sessions ended on password reset. Short-lived access tokens with rotating refresh tokens. Re-authenticate before changing email, password, 2FA or payout details. Some browser SDKs, Supabase's among them, default to `localStorage`: with SSR use the cookie helpers, and otherwise treat XSS as critical.
**Prove:** copy the cookie, log out, replay it: 401.

## A8 JWT algorithm confusion
**Risk:** the server verifies RS256 tokens with a *public* key. An attacker marks a token HS256 and signs it using that public key as the password. A library that believes the token's header accepts it.
**Find:** `verify(token, key)` with no `algorithms`; lists mixing `HS*` with `RS*` or `ES*`; `none`; algorithm read from the token header or from a JWK without `alg`; `kid`, `jku` or `x5u` used to load keys from a path, query or URL; missing `aud`, `iss`, `exp` checks; weak shared secrets (`"secret"`). Hono before 4.11.4 had this flaw.
**Fix:**
```ts
import { jwtVerify, createRemoteJWKSet } from "jose";
const jwks = createRemoteJWKSet(new URL("https://issuer.example/.well-known/jwks.json")); // fixed URL
const { payload } = await jwtVerify(token, jwks, {
  algorithms: ["RS256"], issuer: "https://issuer.example", audience: "my-api",
});
```
One algorithm family per key. Shared secrets: at least 32 random bytes. Never put a token's own values into the key lookup without an allowlist.
**Prove:** in a unit test, tokens with `alg: none`, HS256 signed with the public key, wrong `aud`, and expired are all rejected.

## A4 nOAuth: email spoofing through Microsoft login
**Risk:** in Microsoft Entra ID, a tenant admin can set any email on an account. An attacker makes their own tenant, sets the victim's email, presses "Sign in with Microsoft", and lands in the victim's account.
**Find:** multi-tenant Microsoft login (`common` or `organizations`) where users are looked up by `email`, `upn` or `preferred_username`; Auth.js `allowDangerousEmailAccountLinking: true`; any provider whose email is used without `email_verified`.
**Fix:** identify users by `iss` + `sub` (or `tid` + `oid`) and never by email. Do not auto-link accounts by email: ask the person to log in the old way first. Single-company app: use that company's tenant ID as the authority and validate `tid`. Check that the app registration has `removeUnverifiedEmailClaim` on (default for apps created after June 2023; older ones may not) and request the `xms_edov` claim, which says whether the domain owner verified the email. When migrating old accounts from email keys, require proof of the mailbox.
**Prove:** a test token with the same email but a different `tid` / `oid` creates or finds a *different* user.

## A3 SAML bypass and forging
**Risk:** one flaw in signature handling lets someone sign in as any employee of any customer.
**Find:** outdated libraries (see `vulnerable-versions.md`); hand-written XML signature checks; code that verifies one element and then reads another with XPath; options such as `wantAssertionsSigned: false`; the certificate taken from the response itself; no check of audience, recipient, expiry or `InResponseTo`; one customer's IdP able to assert emails from another customer's domain.
**Fix:** prefer a hosted SSO provider, or OIDC. Otherwise: a current library, signed assertions required, the IdP certificate pinned per customer, and **only the data the library returns from the verified element**. Check `Audience`, `Recipient`, `NotOnOrAfter` and `InResponseTo`, and store assertion IDs so each works once. Bind every IdP to its tenant and verified domains. Refuse DOCTYPE (A18). If the company runs its own IdP, its signing key is a crown jewel: whoever steals it can forge any login, so keep it in an HSM and be ready to rotate it.
**Prove:** in tests, unsigned, altered, expired, replayed and wrong-audience responses are refused, as is IdP A asserting a user of tenant B.

## A2 The 52-character login
**Risk:** bcrypt reads only the first 72 bytes. In 2024 Okta hashed `userId + username + password` for a cache key; with a username of 52 or more characters the password fell past byte 72, so *any* password matched.
**Find:** `bcrypt.hash(a + b + ...)`; bcrypt used for cache keys, API keys or tokens; a pepper joined before the password; no maximum password length. Emoji and non-Latin letters use several bytes each, so 72 bytes can be 18 characters.
**Fix:** passwords: Argon2id, one field only. If staying on bcrypt, reject passwords over 72 *bytes* (`Buffer.byteLength(pw)`) rather than cutting them silently. Cache keys: a keyed hash with length-prefixed fields (`keyedHash` in the helpers). Do not let a cached login skip the directory check or MFA.
**Prove:** hash with an 80-character username and the right password, then check a wrong password: it must fail.

## A6 2FA code replay
**Risk:** a code seen over a shoulder or through a phishing page works again for the rest of its window.
**Find:** `totp.verify()` returning true with nothing recorded; `window` over 1; no attempt limit (six digits fall quickly to guessing); a session that is fully valid before the 2FA step; backup codes stored in plain text or reusable; 2FA that can be switched off without re-authentication; the code checked in the browser.
**Fix:** record the last used time step, consumed atomically (`matchTotp` in the helpers shows the SQL): accept only when one row changed. About 5 attempts per *account*, then a delay. Before 2FA, issue only a short-lived "pending" session that can do nothing else. Hash backup codes, single use. Emailed or texted codes: random (A13), hashed, 10 minutes, single use, void when a new one is sent. Passkeys resist this whole class.
**Prove:** the same valid code submitted twice, and twice at the same moment: exactly one success.

## A13 Predictable Math.random tokens
**Risk:** `Math.random()` is not secret randomness. From a few outputs its internal state can be recovered and the next ones predicted, including the victim's reset link.
**Find:** `Math.random()`, `Date.now()`, `uniqid()`, Python `random`, a hash of the time or email, UUID v1, short codes or sequential IDs used for resets, invites, sessions, API keys, OTPs, share links or coupons. Harmless for animations, sampling and test data: do not report those.
**Fix:** `crypto.randomBytes(32).toString("base64url")`, or `secrets.token_urlsafe(32)`. Digit codes: `crypto.randomInt(0, 1_000_000)` with padding and an attempt limit. Store only a SHA-256 of the token, with an expiry and single use.
**Prove:** grep shows no weak source near a token; a used or expired token fails.

## A14 Timing attack
**Risk:** `===` stops at the first wrong byte, so response time leaks a secret little by little. More practical: login answers faster for emails that do not exist, which reveals who has an account.
**Find:** `===`, `==` or `!==` on signatures, API keys, tokens, OTPs or cron secrets; login that skips hashing when no user is found; different wording for "no such user" and "wrong password", also on signup and reset.
**Fix:** `safeEqual` in the helpers, or `hmac.compare_digest`. Better, look tokens up by their *hash*. In login, verify against a dummy hash when there is no user, and give one message and one status for both.
**Prove:** unit test equal, unequal and different-length values (Node's `timingSafeEqual` throws on different lengths). Compare median login times locally for known and unknown emails.

## A15 Padding oracle via cookies
**Risk:** with AES-CBC and no integrity check, any difference between "bad padding" and "bad content" lets an attacker decrypt a cookie, then write their own, without the key.
**Find:** `aes-*-cbc`, `aes-*-ecb` or `MODE_CBC` with no HMAC; a fixed IV; `createCipher` (no IV); different errors for decryption and parsing failures; cookies that are only base64 or JSON, which need no attack at all; GCM without a full 16-byte tag, or with a reused nonce.
**Fix:** best: the cookie holds a random session ID and the data stays on the server. Otherwise authenticated encryption: `seal` / `open` in the helpers (AES-256-GCM), or `iron-session`. One identical response for every failure. A 32-byte random key from the environment, not a password. Expire old cookies on migration.
**Prove:** flip each byte of a sealed cookie in a test: every variant gives the same "logged out" answer.

## A20 Unicode username cloning
**Risk:** `аdmin` with a Cyrillic "а" looks the same as `admin`: impersonation. Worse, if signup and login normalize differently, the clone can *collide* with the real account and take it over through password reset.
**Find:** usernames accepted as any string; uniqueness checked on the raw text; `toLowerCase()` in one place and database `ILIKE` or `CITEXT` in another; normalization after the uniqueness check; reset emails sent to the address *typed in* rather than the one stored.
**Fix:** simplest: handles are `[a-z0-9_-]`, checked before case folding, lowercase, UNIQUE in the database, with reserved names (`canonicalUsername` in the helpers). Free-form display names are fine, but always show the handle or a verified badge beside them, and strip invisible and direction-changing characters. If handles must allow Unicode: PRECIS or NFKC plus case folding *once, before* the check, a single script per name, and a UTS #39 confusables comparison. Emails: normalize the same way everywhere, and send resets only to the stored address.
**Prove:** with `alice` registered, a Cyrillic look-alike, `ALICE`, and one with a zero-width space are all refused.

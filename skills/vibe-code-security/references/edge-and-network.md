# Edge and network: C4, C5, C3, A19, A11, A10, A9, A1

First find out what sits in front of the app (Vercel, Netlify, Cloudflare, nginx, a load balancer, nothing). On managed platforms the provider handles A1 and most of A9, so say that instead of inventing work. On a self-run VPS, all of it is the owner's job.

**Origin lock:** if a CDN or WAF protects the app, the origin must refuse everyone else (firewall to the CDN's ranges, authenticated origin pulls or a tunnel). Otherwise attackers go around it, and A11's headers can be faked.

## C4 Server-side request forgery
**Risk:** "import from URL" makes your server fetch *its own* internal addresses, such as cloud credentials at `169.254.169.254`, or databases and admin panels on the private network.
**Find:** `fetch`, `axios`, `requests`, headless browsers, image proxies, link previews, PDF generators, webhook senders or AI "browse" tools given a user URL; Next.js `images.remotePatterns` with `**`; user input inside a host name.
**Fix:** best: allowlist the hosts. For arbitrary URLs: https only, resolve DNS and refuse non-public addresses *at connection time* (a check beforehand is beaten by DNS rebinding), re-check every redirect, limit size and time, forward no cookies or credentials, and do not return raw errors. `safeFetch` in the helpers does this. Also enforce it in the network: egress rules, and IMDSv2 required on AWS. Headless browsers need network-level blocking, since pages make their own requests.
**Prove:** unit test loopback, private, link-local, IPv4-mapped IPv6 and decimal forms, and a redirect to an internal address: all refused.

## C5 Misconfigured CORS
**Risk:** any website a logged-in user visits can read their data from your API.
**Find:** Origin reflected back together with `Access-Control-Allow-Credentials: true`; `cors({ origin: true, credentials: true })`; checks by `includes`, `endsWith("example.com")` or an unescaped regex; `null` allowed; `*` on APIs that rely on network position. `*` *without* credentials on a truly public API is fine.
**Fix:** exact list of origins, credentials only where needed, and `Vary: Origin`. Same-origin apps need no CORS headers at all: delete them. CORS is not authentication, since it does not stop curl.
**Prove:** a request with `Origin: https://not-allowed.example` gets no `Access-Control-Allow-Origin`.

## C3 Cross-site request forgery
**Risk:** another site submits a form to yours, and the user's cookies make it count: email changed, money sent.
**Find:** cookie sessions plus state-changing routes with no Origin check or token; `SameSite=None`; changes made by **GET**; `csrf_exempt` or `csrf: false`; JSON APIs that also parse form or `text/plain` bodies; OAuth without `state`. APIs that use only an `Authorization` header are not affected. Next.js Server Actions check Origin themselves; Route Handlers do not.
**Fix:** `SameSite=Lax` (or `Strict`) and an exact Origin check on every non-GET, or the framework's CSRF token. GET never changes anything. Do not rely on SameSite alone: sibling subdomains count as same-site. Re-authenticate for critical actions.
**Prove:** a POST with a valid cookie and a foreign Origin gets 403 and changes nothing.

## A19 WebSocket hijacking
**Risk:** browsers let *any* site open a WebSocket to yours with the user's cookies, and CORS does not apply. The attacker's page reads the live chat as the victim.
**Find:** `new WebSocketServer` or an `upgrade` handler without an Origin check; Socket.IO relying on its `cors` option (it does not cover the WebSocket transport: use `allowRequest`); auth only at connection; client-chosen channel names with no membership check; Supabase Realtime channels that are not private.
**Fix:** in the upgrade handler, before accepting: exact Origin match, then authenticate. Better, use a single-use ticket that lasts seconds, fetched by an authenticated request. Authorize *every message and subscription*, close sockets on logout, set `maxPayload` and message rate limits, and use `wss` only.
**Prove:** an upgrade with a foreign Origin, or none, gets 403; user A cannot subscribe to B's channel.

## A11 Spoofed IP headers
**Risk:** `X-Forwarded-For` is just text the client can send. Change it on each request and per-IP limits, bans and allowlists disappear.
**Find:** the *first* value of `x-forwarded-for`; `app.set("trust proxy", true)`; `cf-connecting-ip`, `x-real-ip` or `true-client-ip` read when the origin is reachable directly; IP used as proof of identity ("internal only").
**Fix:** trust exactly the proxies you run: `app.set("trust proxy", 1)` for one proxy, nginx `set_real_ip_from` with its ranges, or the platform's own trusted value. Counting from the right, take the address your outermost trusted proxy saw. Lock the origin. Rate limit logins per *account* as well as per IP. Never use IP alone for access. Keep the counters in shared storage: in-memory ones reset on every serverless start.
**Prove:** 20 local requests with a different `X-Forwarded-For` each still trip the limit.

## A10 Cache poisoning (and cache deception)
**Risk:** poisoning: an attacker's version of a page is cached and served to all. Deception: a victim's private page is cached and served to the attacker.
**Find:** responses that change with a header missing from the cache key (`X-Forwarded-Host`, `Host`, `X-Original-URL`); absolute links, redirects or **password-reset emails built from `Host`**; `Cache-Control: public` or `s-maxage` on logged-in pages; CDN "cache everything" rules or rules by extension (`/account/x.css`); Next.js `force-static`, `revalidate`, `unstable_cache` or `use cache` around per-user data without the user in the key.
**Fix:** build URLs from a configured `APP_URL`, and have the proxy reject unknown hosts. Send `Cache-Control: private, no-store` for anything behind login. Put everything that changes the response in the key, or strip it at the edge. Do not cache errors for long. Follow the origin's cache headers rather than file extensions.
**Prove:** request a page with a marker in `X-Forwarded-Host` and the marker never appears in the body; two users get different account pages with `no-store`. Test on staging, with a throwaway query string so real visitors are not affected.

## A9 Request smuggling
**Risk:** when proxy and app disagree on where a request ends, an attacker hides a second request in the first. It skips the proxy's rules or attaches to the next visitor.
**Find:** `insecureHTTPParser: true` or `--insecure-http-parser`; hand-written proxies or raw socket HTTP parsing; chains of old proxies; outdated servers (Kestrel's CVE-2025-55315 is a recent case); HTTP/2 at the edge downgraded to HTTP/1.1 behind it; security rules that exist only at the proxy.
**Fix:** patch every hop; remove lenient parser flags; use HTTP/2 to the origin where supported; refuse requests that carry both `Content-Length` and `Transfer-Encoding`, or malformed chunking, and close the connection; fewer hops. Keep authorization in the app, so a smuggled request still meets a check.
**Prove:** by version and configuration. Send live desync probes only to an isolated staging stack, since on shared infrastructure they can hit other people's requests.

## A1 HTTP/2 Rapid Reset
**Risk:** a client opens and cancels streams endlessly; each costs the server work, so one machine can take it down. The 2025 variant, MadeYouReset (CVE-2025-8671), makes the *server* do the cancelling.
**Find:** who terminates HTTP/2? A CDN or platform: the provider has mitigated it, so check that the origin is locked. Directly exposed nginx, Node `http2`, Go, Envoy, Tomcat, Netty or Caddy: compare the version with that vendor's advisory for *both* CVEs.
**Fix:** put a DDoS-protecting CDN in front and lock the origin. Patch the server. Keep concurrent streams near 100, keep nginx `keepalive_requests` at its default, and set timeouts and per-connection limits. If a server cannot be patched, switch HTTP/2 off on it.
**Prove:** by version, config and an origin that refuses direct connections. Do not load test production, or any host without permission.

## Headers worth setting once
`Strict-Transport-Security`, `Content-Security-Policy` (with `frame-ancestors`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`. Low severity when missing: list them once, not as four findings.

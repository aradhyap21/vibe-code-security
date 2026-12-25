# Dependency and version check

Version facts expire. The table is a snapshot from **2026-12-25** to show what to look for; always confirm against live sources before telling someone they are up to date.

## Procedure
1. Read the **lockfile**, not the ranges in the manifest. Find every copy: `npm ls next`, `npm ls xml-crypto`.
2. Run the audit tool: `npm audit` / `pnpm audit` / `pip-audit` / `bundle-audit` / `govulncheck ./...` / `composer audit`.
3. **Also open the vendor's own security page** for the web framework, auth library and server. Advisory feeds lag or miss entries. On 2026-12-25, `npm audit` reported 0 vulnerabilities for `next@16.5.1`, although eight advisories fixed in 16.5.2 had been public since 15 December.
   - Next.js: github.com/vercel/next.js/security/advisories and nextjs.org/blog
   - React: react.dev/blog. Supabase: Security Advisor in the dashboard. Node.js: nodejs.org/en/blog/vulnerability
4. Upgrade inside the same major line first, run the app's tests, then plan major upgrades separately.
5. After an actively exploited RCE, patching is not enough: rotate every secret the server could read, and look for unknown processes, files and accounts.

## Snapshot
| Package | Safe from | Why it matters |
|---|---|---|
| `next` 16.x | 16.5.2 | Dec 2026 batch: credential disclosure, middleware bypass, XSS, DoS |
| `next` 15.x | 15.5.31 | Same batch |
| `next` 14 and older | none | No longer patched; move to 15 or 16 |
| `react-server-dom-*` 19.x | 19.0.9, 19.1.10, 19.2.9, 19.3.1 | 14 Oct 2026 releases, matched by date to a rare code-execution flaw in 19.0.0 to 19.3.0. CVE-2025-55182 "React2Shell", unauthenticated RCE, was fixed earlier in 19.0.1, 19.1.2 and 19.2.1. Next.js bundles its own copy, so check `next` too |
| `next` middleware (old) | 12.3.5, 13.5.9, 14.2.25, 15.2.3 | CVE-2025-29927, middleware auth skipped by a header |
| `xml-crypto` | 6.0.1, 3.2.1, 2.1.6 | CVE-2025-29774 / 29775, SAML signature bypass |
| `@node-saml/node-saml` | 5.1.0 | SAML authentication bypass |
| `samlify` | 2.13.0 | CVE-2025-47949 fixed in 2.10.0, a later XML injection in 2.13.0 |
| `ruby-saml` | 1.18.0 | CVE-2025-25291 / 25292 / 66567, parser differential |
| `hono` | 4.12.25 or later | JWT algorithm confusion fixed in 4.11.4; credentialed CORS reflection in 4.12.25 |
| `jsonwebtoken` | 9.0.0 | Unsafe default algorithms and key types |
| ASP.NET Core / Kestrel | Oct 2025 patches | CVE-2025-55315, request smuggling |
| HTTP/2 servers | Oct 2023 and Aug 2025 patches | CVE-2023-44487 Rapid Reset, CVE-2025-8671 MadeYouReset |

`scripts/version_floors.json` holds the npm rows for the scanner. If you find newer minimums, tell the owner the live number, not this one.

## Supply chain
AI assistants sometimes invent package names, and attackers register them. For each unfamiliar dependency, confirm that it exists, is the one intended, and has real history (`npm view <pkg> time maintainers repository`). Commit the lockfile, install with `npm ci`, and be wary of install scripts.

# Vibe Code Security

A [Claude](https://claude.ai) skill that audits and hardens AI-built apps (Lovable, Bolt, v0, Cursor, Replit, Claude Code) against 38 named attacks. It finds the hole, explains it in plain language, fixes it if you ask, and tests the fix.

Ask Claude something like:

> Is my app safe to launch?

## Install

**Claude Code**, for all your projects:

```bash
git clone https://github.com/aradhyap21/vibe-code-security.git
mkdir -p ~/.claude/skills
cp -r vibe-code-security/skills/vibe-code-security ~/.claude/skills/
```

For one project only, copy it to `.claude/skills/` inside that project instead.

**Claude app:** download [`vibe-code-security.skill`](https://github.com/aradhyap21/vibe-code-security/raw/main/vibe-code-security.skill) and upload it where you manage your skills, if your plan and organization allow it.

## What it checks

| Advanced attacks | | Core holes | |
|---|---|---|---|
| HTTP/2 Rapid Reset | 52-character login (bcrypt) | SQL injection | Cross-site scripting |
| SAML bypass and forging | nOAuth email spoofing | CSRF | SSRF |
| GraphQL alias abuse | 2FA code replay | Misconfigured CORS | Remote code execution |
| ReDoS | JWT algorithm confusion | Prompt injection | Session hijacking |
| Request smuggling | Cache poisoning | Exposed API keys | Unauthenticated endpoints |
| Spoofed IP headers | Views bypassing RLS | Mass assignment | Unverified webhooks |
| Predictable `Math.random` tokens | Timing attacks | Public storage buckets | No input validation |
| Padding oracle via cookies | Prototype pollution to RCE | No file upload validation | Excessive AI permissions |
| Template injection | XXE file read | Privilege escalation | Authentication bypass |
| WebSocket hijacking | Unicode username cloning | | |

## Use the parts without Claude

The scanner needs only Python 3.9 or later. It reads files, sends nothing anywhere, and redacts the secrets it recognizes.

```bash
cd vibe-code-security/skills/vibe-code-security
python3 scripts/scan.py /path/to/app              # leads for all 38 checks
python3 scripts/scan.py --bundle /path/to/dist    # secrets shipped to browsers
```

- [`assets/postgres-audit.sql`](skills/vibe-code-security/assets/postgres-audit.sql): read-only audit for Supabase and Postgres. Finds tables without RLS, views that bypass it, and columns users should not be able to write.
- [`assets/security-helpers.mjs`](skills/vibe-code-security/assets/security-helpers.mjs): dependency-free Node 20+ helpers for tokens, constant-time comparison, encrypted cookies, TOTP, webhooks, usernames and SSRF-safe fetching. Run the tests with `node --test` in `assets/`.
- [`references/`](skills/vibe-code-security/references): risk, detection, fix and proof for each check.

## Limits

- Scanner results are leads to trace, not confirmed vulnerabilities. "No signal" does not mean safe.
- Package versions are a snapshot from 2026-12-25. Check the vendor's own advisories too.
- No audit proves an app is unhackable. For payments, health data or children's data, also get an independent penetration test.
- Use it only on apps you own or are authorized to test.

## Contributing

Issues and pull requests are welcome, especially false alarms, missed patterns and newer version minimums. Do not post real secrets or details of a live vulnerability in someone else's app.

## License

[MIT](LICENSE)

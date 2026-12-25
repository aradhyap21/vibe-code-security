# Injection and parsing: C1, C2, C6, C14, C15, A16, A17, A18, A7

One root cause: data from outside gets treated as code. Fix it by keeping the two in separate channels; escaping or blocklisting by hand is the fallback that fails.

## C1 SQL injection
**Risk:** a text box can read, change or delete the whole database.
**Find:** queries built with `${}`, `+`, f-strings, `%` or `.format`; Prisma `$queryRawUnsafe` / `$executeRawUnsafe`, `Prisma.raw`; Knex `raw`; Drizzle `sql.raw`; `text(f"...")`; `EXECUTE` with `||` inside PL/pgSQL; Supabase `.or()` / `.filter()` strings containing user text. Easy to miss: `ORDER BY` columns, table names, `LIMIT`, and stored values reused in a later query. NoSQL has the same problem: `find({ email: req.body.email })` accepts `{"$ne": null}` unless the type is checked.
**Fix:** bound parameters everywhere: `db.query("select * from t where id = $1", [id])`, or tagged `` prisma.$queryRaw`...${id}` `` (safe, though it looks like string building). Names cannot be parameters: map them through a fixed list, `const col = { date: "created_at", name: "name" }[input] ?? "created_at"`. In PL/pgSQL use `format('%I', name)` and `USING`. Give the app a database role that cannot drop tables.
**Prove:** a test with a value containing a single quote returns normal results or no rows, never a database error.

## C2 Cross-site scripting
**Risk:** a comment or profile name runs script in other users' browsers and acts as them.
**Find:** `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, `|safe`, `<%- %>`, `insertAdjacentHTML`; Markdown with raw HTML enabled (`rehype-raw`, `marked` unsanitized); user URLs in `href` or `src` (`javascript:`); JSON written into a `<script>` tag; uploaded SVG or HTML served from the app's domain; **LLM output rendered as HTML**.
**Fix:** render as text. If HTML is required, sanitize at output with DOMPurify (or `rehype-sanitize`), and allow only `http`, `https` and `mailto` URLs. In script tags, escape `<` as `\u003c`. Then add a Content-Security-Policy with nonces and no `unsafe-inline` as a second layer, not a substitute.
**Prove:** save `<b>x</b>` and a `javascript:` link in every free-text field; every screen, email and admin page shows them as text or drops them. Admin panels are the usual miss.

## C6 Remote code execution
**Risk:** full control of the server and every secret on it.
**Find:** `eval`, `new Function`, `vm.runIn*` (not a sandbox), `child_process.exec` or `execSync` with a template string, `shell: true`, Python `os.system`, `pickle.loads`, `yaml.load` without SafeLoader, `torch.load` on untrusted files, PHP `unserialize`, dynamic `import()` or `require()` of user paths, "run code" and formula features, LLM output that gets executed. Also outdated React Server Components or Next.js: see `vulnerable-versions.md`, since that RCE needs no mistake in the app.
**Fix:** `execFile("convert", [input, output])` with an argument array and no shell, `--` before user values so they cannot become flags, and a fixed list of commands. Use `JSON.parse`, `yaml.safe_load`. If users must run code, use an isolated service (a microVM or container with no network, no secrets, and time and memory limits). Run the app as a non-root user.
**Prove:** a filename containing `;` and `$( )` is treated as a literal filename in a test.

## C14 No input validation
**Risk:** the enabler for most of this list, plus business abuse: quantity `-5`, price `0`, a 50 MB "name".
**Find:** handlers that use `req.body`, `params`, `searchParams`, headers or cookies with no schema; checks that exist only in the form; TypeScript types used as if they checked anything at runtime (`as User`).
**Fix:** parse every input on the server at the boundary with Zod, Valibot, Pydantic or similar: strict objects, types, lengths, ranges, enums. Set a body size limit. Recalculate prices and totals on the server. Validation does not replace parameterized queries or output encoding.
**Prove:** wrong type, missing field, extra field, negative, huge and empty each give 400 without a stack trace.

## C15 No file upload validation
**Risk:** stored XSS through SVG or HTML, overwritten files through `../`, server crashes from giant images, malware hosted on the owner's domain.
**Find:** trust in the browser's `Content-Type` or the extension; the original filename used in a path; no size limit; uploads saved under the web root; ZIPs extracted without path checks ("zip slip"); presigned upload URLs with no type or size conditions.
**Fix:** require login and a quota; set the size limit while streaming; detect type from the bytes and compare with an allowlist; generate the stored name yourself; re-encode images (this also strips metadata); reject SVG or sanitize it; cap pixel dimensions and unpacked archive size; serve from a separate domain or bucket with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`. Scan for malware if users download each other's files.
**Prove:** renamed HTML, an SVG, an oversize file and a name containing `../` are all refused.

## A16 Prototype pollution into RCE
**Risk:** JSON with a `__proto__` key changes *every* object in the Node process: `user.isAdmin` becomes true everywhere, or options passed to `child_process` or a template engine turn into code execution.
**Find:** hand-written `merge`, `extend`, `deepSet`, `setPath`; old `lodash` (`merge`, `set`, `defaultsDeep`), `qs`, `minimist`; `obj[key1][key2] = value` with user keys; settings or preferences endpoints that merge JSON.
**Fix:** validate with a strict schema *before* merging, so unknown keys never arrive. Use `Map` or `Object.create(null)` for user-keyed data. In any merge, skip `__proto__`, `constructor` and `prototype`. Read security flags with `Object.hasOwn(user, "isAdmin")`. As a second layer, start Node with `--disable-proto=delete` (it does not cover `constructor.prototype`).
**Prove:** in a unit test, merge `JSON.parse('{"__proto__":{"polluted":true}}')`, then assert `({}).polluted === undefined`. Repeat for `constructor.prototype`.

## A17 Template injection
**Risk:** if user text *is* the template, the template language runs it on the server.
**Find:** `render_template_string(user)`, `Template(user)`, `env.from_string(user)`, `ejs.render(user)`, `Handlebars.compile(user)`, `pug.compile(user)`, `nunjucks.renderString(user)`; f-strings that build a template before rendering; "customize your email" and invoice features; EJS called with `req.query` or `req.body` as its options object.
**Fix:** templates are fixed files; user values go in as data: `render("welcome.html", name=name)`. If customers must edit templates, use a logic-less language (Mustache, or simple `{{name}}` replacement from an allowlist). Jinja's `SandboxedEnvironment` helps but is not enough alone for hostile users.
**Prove:** enter `{{7*7}}` and `<%= 7*7 %>`; the output shows those characters, never `49`.

## A18 XXE file read
**Risk:** an XML file can tell the parser to load `/etc/passwd` or an internal URL and return it.
**Find:** any XML parsing, including hidden XML: SVG, DOCX, XLSX, SAML, RSS, sitemaps, SOAP. Flags that switch it on: `libxmljs` `noent: true`, `lxml` `resolve_entities=True` or `load_dtd=True`, PHP `LIBXML_NOENT`, Java `DocumentBuilderFactory` with default settings.
**Fix:** refuse any document that has a DOCTYPE. Python: `defusedxml`, or `lxml.etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)`. Java: set `disallow-doctype-decl` to true. Node: `fast-xml-parser` or another parser that does not load external entities, kept up to date.
**Prove:** in a test, an XML file declaring an entity that points to a harmless temp file is refused, and the temp file's content never appears.

## A7 ReDoS
**Risk:** one 50-character string makes a regex run for minutes. Node has one thread, so the whole site stops.
**Find:** nested or overlapping repetition: `(a+)+`, `(\w+\s?)*$`, `(.*,)*`, `(a|a)*`; hand-made email, URL and HTML regexes; `new RegExp(userInput)`; libraries flagged by the audit. Check suspects with the `recheck` or `safe-regex2` package.
**Fix:** cap the length *before* the regex (254 for an email), then simplify it: an email check needs only `/^[^\s@]+@[^\s@]+$/` plus a confirmation email. Use `re2` for patterns from users. Python's `re` has no timeout. Set limits in the validation schema (`.max()` before `.regex()`).
**Prove:** locally, time the regex on inputs of 20, 25 and 30 characters that *almost* match. Time that doubles with each extra character is the bug; after the fix it stays flat.

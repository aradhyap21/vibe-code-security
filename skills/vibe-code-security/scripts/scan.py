#!/usr/bin/env python3
"""Find leads for the 38 checks of the vibe-code-security skill.

    scan.py APP_DIR [--md FILE] [--json FILE]
    scan.py --bundle BUILD_DIR      look only for secrets in shipped browser code

Reads files only: no network, no packages, nothing executed. Secrets are redacted.
Results are LEADS for a human or Claude to trace, not proven vulnerabilities, and
"no signal" never means safe.
"""
import argparse
import base64
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

NAMES = {
    "A1": "HTTP/2 Rapid Reset", "A2": "52-character login (bcrypt truncation)", "A3": "SAML bypass and forging",
    "A4": "nOAuth email spoofing", "A5": "GraphQL alias abuse", "A6": "2FA code replay", "A7": "ReDoS",
    "A8": "JWT algorithm confusion", "A9": "Request smuggling", "A10": "Cache poisoning", "A11": "Spoofed IP header",
    "A12": "Views bypass RLS", "A13": "Predictable Math.random tokens", "A14": "Timing attack",
    "A15": "Padding oracle via cookies", "A16": "Prototype pollution to RCE", "A17": "Template injection",
    "A18": "XXE file read", "A19": "WebSocket hijacking", "A20": "Unicode username cloning",
    "C1": "SQL injection", "C2": "Cross-site scripting", "C3": "CSRF", "C4": "SSRF", "C5": "Misconfigured CORS",
    "C6": "Remote code execution", "C7": "Prompt injection", "C8": "Session hijacking", "C9": "Exposed API keys",
    "C10": "Unauthenticated endpoints", "C11": "Mass assignment", "C12": "Unverified webhooks",
    "C13": "Public storage buckets", "C14": "No input validation", "C15": "No file upload validation",
    "C16": "Excessive AI permissions", "C17": "Privilege escalation", "C18": "Authentication bypass",
}
SKIP_DIRS = {"node_modules", ".git", ".next", ".nuxt", ".svelte-kit", "dist", "build", "out", "coverage", "vendor",
             ".venv", "venv", "__pycache__", ".turbo", ".cache", ".vercel", ".output", "target", "site-packages"}
CODE = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro", ".py", ".rb", ".php", ".go", ".java", ".cs"}
MARKUP = {".html", ".ejs", ".hbs", ".jinja", ".j2", ".erb"}
CONFIG = {".json", ".toml", ".yml", ".yaml", ".conf", ".tf", ".rules", ".ini"}
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".astro"}
PY = {".py"}
ALL = CODE | MARKUP | CONFIG
MAX_BYTES = 1_500_000
MAX_LINE = 2000          # longer lines are minified: skip the code rules there
TESTS = re.compile(r"(?:^|/)(?:tests?|__tests__|e2e|cypress)/|\.(?:spec|test)\.\w+$")  # secrets only
PER_RULE_FILE = 5        # keep one noisy file from burying the rest

# Text that a request controls.
REQ = r"(?:req(?:uest)?\.(?:body|query|params|headers|cookies|args|form|json|files|values|GET|POST)|searchParams|params\.|body\.|input\.|query\.)"
SECRETISH = r"(?:token|secret|signature|\bsig\b|api_?key|password|passwd|\botp\b|csrf|hmac|digest)"

# (id, strength, extensions, pattern, note). "strong" = usually real; "lead" = trace it.
LINE_RULES = [
    ("C1", "strong", CODE, r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(", "raw SQL API that does not bind values"),
    ("C1", "strong", CODE, r"(?i)[\"'](?:select\b.{1,200}\bfrom|insert\s+into|update\b.{1,80}\bset|delete\s+from)\b[^\"]*[\"']\s*(?:\+|\.format\(|%\s*[\(\w])", "SQL built by joining strings"),
    ("C1", "lead", CODE, r"\bsql\.raw\(|\bPrisma\.raw\(|\bknex\.raw\(\s*`|\.or\(\s*`[^`]*\$\{", "raw SQL or filter string"),
    ("C2", "lead", CODE | MARKUP, r"dangerouslySetInnerHTML|\.(?:inner|outer)HTML\s*=|insertAdjacentHTML|\bv-html\b|\{@html|document\.write\(|rehypeRaw|<%-(?!\s*include)|\|\s*safe\b|\bmark_safe\(", "HTML rendered without escaping: is the source sanitized?"),
    ("C3", "strong", CODE, r"@csrf_exempt|csrf\s*:\s*false|csrfProtection\s*:\s*false|WTF_CSRF_ENABLED\s*=\s*False", "CSRF protection switched off"),
    ("C3", "lead", CODE, r"(?i)samesite['\"]?\s*[:=]\s*['\"]none", "SameSite=None cookie: Origin check needed"),
    ("C4", "strong", CODE, r"(?:\bfetch|axios(?:\.\w+)?|\bgot|requests\.\w+|httpx\.\w+|urlopen|page\.goto)\(\s*(?:await\s+)?" + REQ, "server request to a user-supplied URL"),
    ("C4", "lead", CODE, r"(?:\bfetch|axios(?:\.\w+)?|\bgot|requests\.\w+|httpx\.\w+|urlopen|page\.goto)\(\s*(?:await\s+)?\w*(?:url|uri|link|href)\b", "request to a URL held in a variable: on the server, can a user choose it?"),
    ("C4", "lead", JS, r"hostname\s*:\s*['\"]\*\*?['\"]", "image proxy open to every host"),
    ("C5", "strong", CODE, r"origin\s*:\s*true\b|(?i:access-control-allow-origin)['\"]?\s*[,:\]=]+\s*(?:req|request|origin\b)|origin\.(?:endsWith|includes|startsWith)\(", "Origin reflected or loosely matched"),
    ("C5", "lead", CODE | CONFIG, r"(?i)access-control-allow-origin['\"]?\s*[,:=]\s*['\"]?\*|allow_origins\s*=\s*\[\s*['\"]\*", "CORS open to all origins"),
    ("C6", "strong", CODE, r"(?<![\w.])eval\(|\bmathjs?\.eval|\bserialize\.unserialize\(|new Function\(|\bvm\.runIn|\bos\.system\(|shell\s*=\s*True|\bpickle\.loads?\(|\byaml\.load\((?!.*Safe)|\bunserialize\(\s*\$", "code or shell execution, or unsafe deserialization"),
    ("C6", "strong", JS, r"\bexec(?:Sync)?\(\s*(?:`[^`]*\$\{|['\"][^'\"]*['\"]\s*\+)", "shell command built from a string"),
    ("C6", "lead", JS, r"shell\s*:\s*true", "process started through a shell"),
    ("C7", "lead", CODE, r"(?i)(?:system(?:_?prompt)?|instructions)['\"]?\s*[:=]\s*(?:`[^`]*\$\{|f['\"].*\{)|role['\"]?\s*:\s*['\"]system['\"].*\$\{", "values mixed into the system prompt"),
    ("C7", "strong", CODE, r"(?i)(?:innerHTML\s*=|__html\s*:|\beval\(|\bexec\(|\.query\()\s*(?:await\s+)?(?:completion|aiResponse|llm\w*|modelOutput|message\.content|choices\[)", "model output used as HTML, code or SQL"),
    ("C8", "strong", JS, r"(?i)(?:local|session)Storage\.setItem\(\s*['\"`][^'\"`]*(?:token|jwt|session|auth)", "session token readable by any script"),
    ("C8", "strong", CODE, r"(?i)httponly['\"]?\s*[:=]\s*false|\bsecure['\"]?\s*:\s*false", "cookie protection switched off"),
    ("C10", "strong", CONFIG, r"verify_jwt\s*=\s*false", "edge function open to everyone: does it check the caller itself?"),
    ("C11", "strong", JS, r"(?:\.(?:create|update|insert|upsert|updateOne|findByIdAndUpdate)\(|\bdata\s*:|Object\.assign\([^,]+,)\s*(?:await\s+)?(?:req(?:uest)?\.(?:body|json\(\))|\{\s*\.\.\.\s*(?:req\.body|body|input|data)\b|body\s*[,)}])", "whole request body written to the database"),
    ("C11", "strong", PY, r"\w+\(\s*\*\*\s*(?:request|data|body)\b", "whole request body turned into a record"),
    ("C13", "strong", ALL, r"allow\s+(?:read|write|read,\s*write)\s*:\s*if\s+(?:true|request\.time)|public-read|\"Principal\"\s*:\s*\"\*\"|(?i:createBucket)\(.*public\s*:\s*true", "storage or database open to the public"),
    ("C15", "lead", CODE, r"\.originalname\b|(?:file|upload)\w*\.filename\b|\bmimetype\b.*(?:image|startsWith)|file\.type\b", "trusts the browser's filename or type"),
    ("C16", "strong", CODE, r"(?i)(?:name\s*[:=]\s*['\"]|def\s+|function\s+)(?:run_?sql|execute_?sql|query_?database|run_?command|execute_?command|run_?shell|bash|exec_?code)\b", "very broad AI tool"),
    ("C16", "strong", ALL, r"dangerously-?skip-?permissions|(?i:auto_?approve)['\"]?\s*[:=]\s*(?:true|\[\s*['\"]\*)|bypassPermissions", "AI actions run with no approval"),
    ("C17", "strong", ALL | {".sql"}, r"(?:user_metadata|raw_user_meta_data|userMetadata)['\"]?\s*\)?\s*(?:->>?|\?\.|\.|\[)\s*['\"]?\w{0,20}(?:role|admin|plan|tenant|org)", "role read from metadata the user can edit"),
    ("C17", "strong", CODE, r"(?i)\b(?:role|is_?admin)\s*[:=]\s*(?:await\s+)?(?:req(?:uest)?\.(?:body|query|headers)|body\.|localStorage)", "role taken from the client"),
    ("C18", "strong", JS, r"\bjwt\.decode\(", "token decoded without verification"),
    ("C18", "lead", JS, r"\bjwtDecode\(|\bjwt_decode\(|\bdecodeJwt\(", "token read without verification: fine for display, never for access"),
    ("C18", "strong", CODE, r"verify_signature['\"]?\s*:\s*False", "token decoded without verification"),
    ("C18", "strong", CODE | CONFIG, r"(?i)\b(?:skip|disable|bypass)_?auth\w*\s*[:=]\s*['\"]?(?:true|1)\b|\bmaster_?password\b", "authentication switch-off or backdoor"),
    ("A2", "strong", CODE, r"bcrypt\w*\.(?:hash|hashSync|hashpw|compare|compareSync)\(\s*(?:`[^`]*\$\{[^`]*\$\{|[\w.]+\s*\+)", "joined fields put into bcrypt, which reads only 72 bytes"),
    ("A3", "strong", CODE, r"(?i)want(?:Assertions|AuthnResponse|Response)\w*Signed['\"]?\s*[:=]\s*false|validateInResponseTo\s*:\s*(?:false|['\"]never)|disableRequestedAuthnContext.*signed\s*:\s*false", "SAML verification weakened"),
    ("A4", "strong", CODE, r"allowDangerousEmailAccountLinking\s*:\s*true", "accounts merged by unproven email"),
    ("A7", "lead", CODE, r"^(?=.*\)[+*{])(?=.*(?:/.*/|\bre\.|RegExp|(?i:regex|pattern))).*\((?:\?:)?[^()\n]{0,80}(?:\\[wsdWSD]|[\w\].])[+*]\??[^()\n]{0,80}\)(?:[+*]|\{\d+,\})", "nested repetition in a regex"),
    ("A7", "strong", CODE, r"new RegExp\(\s*(?:" + REQ + r"|search|term|pattern|q\b)|re\.(?:compile|search|match)\(\s*(?:request|user_)", "regex taken from the user"),
    ("A8", "strong", CODE, r"algorithms?['\"]?\s*[:=]\s*\[[^\]]*(?:HS\d+[^\]]*(?:RS|ES|PS)\d+|(?:RS|ES|PS)\d+[^\]]*HS\d+|['\"]none)|algorithms?\s*[:=]\s*\[?\s*(?:header|decoded)\.", "algorithm not pinned to one family"),
    ("A9", "strong", ALL, r"insecureHTTPParser\s*:\s*true|--insecure-http-parser", "lenient HTTP parser"),
    ("A9", "lead", JS, r"net\.createServer\(|httpProxy\.create|createProxyServer\(", "hand-run proxy: check request parsing"),
    ("A10", "strong", CODE, r"https?://\$\{\s*(?:req(?:uest)?\.(?:headers|get|hostname)|host\b|headers\(\))", "URL built from the Host header"),
    ("A10", "lead", CODE, r"(?i)x-forwarded-host|x-original-url", "header often missing from cache keys"),
    ("A11", "strong", CODE, r"(?i)x-forwarded-for.*(?:\[0\]|split)|trust proxy['\"]\s*,\s*true", "client-controlled IP trusted"),
    ("A11", "lead", CODE, r"(?i)cf-connecting-ip|true-client-ip|x-real-ip", "IP header: only valid if the origin is locked"),
    ("A13", "strong", JS, r"(?i)(?:token|secret|otp|code|password|session|invite|reset|api_?key|coupon)\w*\s*[:=].*Math\.random\(|Math\.random\(\).*(?:token|otp|secret|session)", "secret made with Math.random"),
    ("A13", "strong", PY, r"(?i)(?:token|secret|otp|code|password|session|invite|reset|api_?key)\w*\s*=.*\brandom\.(?:rand|choice|sample|getrandbits)", "secret made with Python's random"),
    ("A13", "lead", CODE, r"(?i)(?:token|reset|invite)\w*\s*[!=]=?=?\s*(?:\w+\.)*(?:md5|sha1|sha256)\(", "token derived from a hash: can its input be guessed?"),
    ("A14", "lead", CODE, r"(?i)^(?!.*(?:confirm|cpassword|new_?password|repeat)).*(?:if|return|&&|\|\|)\W.*" + SECRETISH + r"\w*\s*[!=]==?\s*(?!['\"]{2}|null|undefined|None|true|false)(?:\w+\.)*\w|[!=]==?\s*(?:process\.env\.\w*(?:SECRET|TOKEN|KEY)|`Bearer \$\{)", "secret compared with ==="),
    ("A15", "strong", CODE, r"(?i)aes-?\d{3}-(?:cbc|ecb)|\bMODE_(?:CBC|ECB)\b|\bcreateCipher\(", "encryption without tamper protection (safe only with a MAC)"),
    ("A16", "lead", JS, r"\b_\.(?:merge|mergeWith|defaultsDeep|set|setWith)\(|\b(?:deepMerge|deepmerge|mergeDeep|deepAssign|setPath|deepSet)\(|\$\.extend\(\s*true|for\s*\(\s*(?:const|let|var)\s+\w+\s+in\s+(?:source|src|obj|body)", "deep merge: can it receive __proto__?"),
    ("A17", "strong", CODE, r"render_template_string\(|(?:Handlebars|handlebars|pug|ejs|nunjucks|_|doT|Mustache)\.(?:compile|render|renderString|template)\(\s*(?:" + REQ + r"|\w*(?:user|custom)\w*)|\.from_string\(|\bTemplate\(\s*(?:request|user|body)", "template text may come from the user"),
    ("A18", "strong", CODE, r"noent\s*:\s*true|resolve_entities\s*=\s*True|load_dtd\s*=\s*True|LIBXML_NOENT|LIBXML_DTDLOAD|processEntities\s*:\s*true.*external", "XML entities resolved"),
    ("A18", "lead", PY, r"xml\.(?:etree|dom|sax)|from lxml|import lxml", "XML parser: use defusedxml or resolve_entities=False"),
    ("A20", "lead", CODE, r"(?i)\b(?:username|handle|nickname)\w*\s*[:=].*(?:z\.string\(\)(?!.*regex)|\.toLowerCase\(\))", "username rules: are look-alike characters refused?"),
]
SQL_RULES = [
    ("A12", "strong", r"(?is)create\s+(?:or\s+replace\s+)?view\s+(?P<n>[\w.\"]+)(?P<head>.{0,400}?)\bas\b", "view runs with its owner's rights (no security_invoker)"),
    ("A12", "strong", r"(?is)create\s+materialized\s+view\s+(?:if\s+not\s+exists\s+)?(?P<n>[\w.\"]+)", "materialized views cannot enforce RLS"),
    ("A12", "lead", r"(?is)\busing\s*\(\s*true\s*\)|with\s+check\s*\(\s*true\s*\)", "policy lets everyone through: right only for data meant to be public"),
    ("C13", "strong", r"(?is)insert\s+into\s+storage\.buckets[^;]{0,600}\btrue\b", "public storage bucket"),
    ("C1", "strong", r"(?i)\bexecute\s+(?:'[^']*'|\w+)\s*\|\|", "dynamic SQL built by joining"),
]
SECRETS = [
    ("Stripe secret key", r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"), ("Supabase secret key", r"\bsb_secret_[A-Za-z0-9_\-]{16,}"),
    ("Anthropic key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"), ("OpenAI-style key", r"\bsk-(?!ant-)(?:proj-|svcacct-|or-v1-)?[A-Za-z0-9_\-]{20,}"),
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), ("GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"),
    ("Slack token", r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"), ("SendGrid key", r"\bSG\.[\w\-]{16,}\.[\w\-]{16,}"),
    ("Webhook secret", r"\bwhsec_[A-Za-z0-9+/=]{16,}"), ("Resend key", r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ("Database URL with password", r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:/@'\"`]+:(?!\$|<|\[|password@|postgres@)[^\s@'\"`]{4,}@(?!localhost|127\.0\.0\.1)[^\s'\"`]+"),
]
JWT_RE = re.compile(r"\beyJ[\w\-]{10,}\.(eyJ[\w\-]{10,})\.[\w\-]{20,}")
PUBLIC_ENV = re.compile(r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC)_\w*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|DATABASE_URL|(?:OPENAI|ANTHROPIC|GEMINI|GROQ|RESEND|SENDGRID|TWILIO|AWS)\w*(?:KEY|TOKEN))\w*")
AUTH_WORDS = re.compile(r"(?i)\b(?:requireUser|requireAuth|requireRole|requireAdmin|getUser|getClaims|getServerSession|currentUser|verifySession|isAuthenticated|ensureAuth\w*|login_required|get_current_user|jwtVerify|jwt\.verify|safeEqual|timingSafeEqual|compare_digest|constructEvent|verifyWebhook|passport\.authenticate|auth)\s*\(|@login_required|Depends\(\s*get_current|authMiddleware")
SIGNATURE_WORDS = re.compile(r"(?i)constructEvent|verifyWebhook|createHmac|timingSafeEqual|safeEqual|compare_digest|verify_?signature|webhooks?\.(?:verify|unwrap)|svix")
VALIDATE_WORDS = re.compile(r"(?i)safeParse|\.parse\((?!\s*(?:await\s+)?(?:req|raw|text|body\b))|zod|valibot|yup|joi\b|ajv|pydantic|BaseModel|express-validator|\.strict\(\)|verifyWebhook|constructEvent")


SQL_TEXT = re.compile(r"(?is)^\s*(?:with\b.{1,400}?\bas\s*\(|select\b.{1,2000}?\bfrom\b|insert\s+into\b|update\b.{1,200}?\bset\b|delete\s+from\b)")
TEMPLATE = re.compile(r"([\w>)]?)`((?:\\.|[^`\\])*)`")
FSTRING = re.compile(r"(?s)\b(?:[fF][rR]?|[rR][fF])(\"\"\"|\'\'\'|\"|\')(.*?)\1")


def built_sql(suffix, text):
    """Yield (position, text) of SQL with a value interpolated, across lines.
    Tagged templates such as sql`...` bind their values, so they are skipped."""
    if suffix in JS:
        for m in TEMPLATE.finditer(text):
            if not m.group(1) and "${" in m.group(2) and SQL_TEXT.match(m.group(2)):
                yield m.start(), m.group(2)
    elif suffix in PY:
        for m in FSTRING.finditer(text):
            if "{" in m.group(2) and SQL_TEXT.match(m.group(2)):
                yield m.start(), m.group(2)


def redact(text):
    for _, pat in SECRETS:
        text = re.sub(pat, lambda m: m.group(0)[:7] + "...[REDACTED]", text)
    text = JWT_RE.sub("eyJ...[REDACTED]", text)
    # Generic assignments: PASSWORD="hunter2" and friends.
    return re.sub(r"(?i)((?:password|passwd|secret|api_?key|token)\w*['\"]?\s*[:=]\s*['\"])([^'\"\s]{6,})(['\"])", r"\1[REDACTED]\3", text)


def is_service_jwt(match):
    part = match.group(1)
    try:
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        # "supabase-demo" is the published key of every local dev stack.
        return claims.get("role") == "service_role" and claims.get("iss") != "supabase-demo"
    except (ValueError, AttributeError):
        return False


def walk(root, bundle):
    for folder, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in (({"node_modules", ".git"}) if bundle else SKIP_DIRS))
        for name in sorted(files):
            p = Path(folder) / name
            try:
                if p.is_symlink() or p.stat().st_size > (30_000_000 if bundle else MAX_BYTES):
                    continue
            except OSError:
                continue
            yield p


class Scan:
    def __init__(self, root):
        self.root, self.hits, self.seen, self.counts = Path(root), [], set(), defaultdict(int)
        self.files = 0

    def add(self, id_, strength, rel, line, note, text=""):
        key = (id_, rel, line, note)
        self.counts[(id_, rel, note)] += 1
        if key in self.seen or self.counts[(id_, rel, note)] > PER_RULE_FILE:
            return
        self.seen.add(key)
        text = "".join(ch if ch.isprintable() else " " for ch in redact(text)).strip()[:160]
        self.hits.append({"id": id_, "strength": strength, "file": rel, "line": line, "note": note, "text": text})

    def secrets(self, rel, text, where):
        for kind, pat in SECRETS:
            for m in re.finditer(pat, text):
                self.add("C9", "strong", rel, text.count("\n", 0, m.start()) + 1, f"{kind} in {where}", m.group(0))
        for m in JWT_RE.finditer(text):
            if is_service_jwt(m):
                self.add("C9", "strong", rel, text.count("\n", 0, m.start()) + 1, f"Supabase service_role key in {where}", m.group(0))


def scan_sql(s, rel, text):
    clean = re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), text)
    line = lambda pos: clean.count("\n", 0, pos) + 1
    for id_, strength, pat, note in SQL_RULES:
        for m in re.finditer(pat, clean):
            head = m.groupdict().get("head")
            if head is not None and re.search(r"(?i)security_invoker(?!\s*=\s*(?:false|off|0))", head):
                continue
            s.add(id_, strength, rel, line(m.start()), note, " ".join(m.group(0).split()))
    starts = list(re.finditer(r"(?i)create\s+(?:or\s+replace\s+)?function\s+([\w.\"]+)", clean))
    for m, following in zip(starts, starts[1:] + [None]):
        body = clean[m.end():following.start() if following else len(clean)]
        if re.search(r"(?i)security\s+definer", body):
            fixed = re.search(r"(?i)set\s+search_path", body)
            s.add("A12", "lead", rel, line(m.start()), "SECURITY DEFINER function skips RLS: does it check the caller?" + ("" if fixed else " search_path is not fixed"), m.group(1))
    return clean


def rls_gaps(s, sql_files):
    everything = "\n".join(t for _, t in sql_files)
    bare = lambda n: n.replace('"', "").lower().removeprefix("public.")
    enabled = {bare(n) for n in re.findall(r"(?i)alter\s+table\s+(?:if\s+exists\s+|only\s+)*([\w.\"]+)\s+enable\s+row\s+level", everything)}
    supabase = re.search(r"(?i)auth\.uid\(|row\s+level\s+security|storage\.|authenticated|\banon\b", everything) or (s.root / "supabase").exists()
    if not supabase:
        return
    for rel, text in sql_files:
        for m in re.finditer(r"(?i)create\s+table\s+(?:if\s+not\s+exists\s+)?([\w.\"]+)", text):
            name = bare(m.group(1))
            if "." not in name and name not in enabled:
                s.add("A12", "strong", rel, text.count("\n", 0, m.start()) + 1, "table created with no ENABLE ROW LEVEL SECURITY in any migration", m.group(1))


def scan_file_context(s, rel, text, suffix):
    """Checks for what is missing from a file, rather than what is present."""
    low = rel.lower()
    at = lambda pat: (lambda m: text.count("\n", 0, m.start()) + 1 if m else 1)(re.search(pat, text))
    for pos, sql in built_sql(suffix, text):
        s.add("C1", "strong", rel, text.count("\n", 0, pos) + 1, "value interpolated into SQL text: is it bound?", " ".join(sql.split()))
    if suffix in CODE:
        next_route = re.search(r"(?:^|/)route\.(?:ts|js|tsx|jsx)$", low) or "/pages/api/" in "/" + low
        action = re.search(r"^\s*['\"]use server['\"]", text, re.M)
        express = re.search(r"\b(?:app|router|server|fastify)\.(?:get|post|put|patch|delete)\(\s*['\"]/", text)
        python = re.search(r"@\w+\.(?:route|get|post|put|patch|delete)\(", text) if suffix == ".py" else None
        edge = re.search(r"\bDeno\.serve\(|\bserve\(\s*async", text)
        hook = "webhook" in low or re.search(r"(?i)['\"/][\w/-]*webhook", text)
        entry = next_route or action or express or python or edge
        if hook and entry and not SIGNATURE_WORDS.search(text):
            s.add("C12", "strong", rel, at(r"(?i)webhook"), "webhook route with no signature check in this file")
        if entry and not AUTH_WORDS.search(text):
            s.add("C10", "lead", rel, 1, "entry point with no visible login check in this file: is it meant to be public?")
        elif entry and (express or python) and len(re.findall(r"\b(?:app|router|server|fastify)\.(?:get|post|put|patch|delete)\(\s*['\"]/|@\w+\.(?:route|get|post|put|patch|delete)\(", text)) > 1:
            s.add("C10", "lead", rel, 1, "several routes in one file: confirm that each has its own login and ownership check")
        if entry and re.search(r"req(?:uest)?\.(?:body|query|json|formData|args|form)\b", text) and not VALIDATE_WORDS.search(text):
            s.add("C14", "lead", rel, at(r"req(?:uest)?\.(?:body|query|json|formData|args|form)\b"), "request data used with no schema validation in this file")
        if entry and re.search(r"(?i)cookies?\b", text) and re.search(r"\.(?:post|put|patch|delete)\(\s*['\"]/|export\s+(?:async\s+)?function\s+(?:POST|PUT|PATCH|DELETE)", text) and not re.search(r"(?i)csrf|originAllowed|headers\W.{0,12}origin|sameSite['\"]?\s*:\s*['\"](?:lax|strict)", text):
            s.add("C3", "lead", rel, 1, "cookie-using route that changes data, with no Origin, SameSite or CSRF check in this file")
        if re.search(r"new WebSocketServer\(|new WebSocket\.Server\(|\.on\(\s*['\"]upgrade['\"]|new Server\(.*cors", text) and not re.search(r"(?i)originAllowed|verifyClient|allowRequest|headers\.origin", text):
            s.add("A19", "strong", rel, at(r"WebSocketServer\(|WebSocket\.Server\(|upgrade|new Server\("), "WebSocket server with no Origin check in this file")
        if re.search(r"new ApolloServer\(|createYoga\(|graphqlHTTP\(|buildSubgraphSchema|mercurius|strawberry\.", text) and not re.search(r"(?i)armor|maxAlias|aliasLimit|costLimit|complexity", text):
            s.add("A5", "strong", rel, at(r"ApolloServer\(|createYoga\(|graphqlHTTP\(|mercurius"), "GraphQL server with no alias or cost limit in this file")
        if re.search(r"(?i)totp|authenticator|speakeasy|otplib|pyotp", text) and re.search(r"(?i)\bverify\w*\(|\.check\(", text) and not re.search(r"(?i)last_?(?:used_?)?(?:step|counter|code|otp)|used_?(?:codes|at)|matchTotp", text):
            s.add("A6", "strong", rel, at(r"(?i)(?:totp|authenticator|speakeasy|otplib|pyotp)[^\n]*\.(?:verify\w*|check)\("), "2FA code verified, but nothing records that it was used")
        if re.search(r"(?i)microsoft|azure-?ad|entra|login\.microsoftonline", text) and re.search(r"(?i)(?:where|find\w*|eq|get_by|filter\w*)\W.{0,40}\bemail\b", text):
            s.add("A4", "strong", rel, at(r"(?i)(?:where|find\w*|eq|get_by|filter\w*)\W.{0,40}\bemail\b"), "Microsoft login and an account lookup by email in one file")
        if re.search(r"(?i)saml", text):
            s.add("A3", "lead", rel, at(r"(?i)saml"), "SAML code: check library version, signed parts, audience and replay")
        for m in re.finditer(r"\bjwt\.verify\(([^;\n]*(?:\n[^;\n]*){0,4})|\bjwtVerify\(([^;\n]*(?:\n[^;\n]*){0,4})", text):
            if not re.search(r"algorithms?\b", m.group(0)):
                s.add("A8", "lead", rel, text.count("\n", 0, m.start()) + 1, "token verified without a pinned algorithm list", m.group(0).splitlines()[0])
        if re.search(r"\bmulter\(\s*(?:\)|\{(?![^}]*limits))|\.save\(\s*(?:os\.path\.join\()?.*filename", text):
            s.add("C15", "strong", rel, at(r"\bmulter\(|\.save\("), "upload with no size limit or with the user's filename")
        if re.search(r"\bhttp2\.create(?:Secure)?Server\(", text):
            s.add("A1", "lead", rel, at(r"http2\.create"), "app terminates HTTP/2 itself: check the Node version and what is in front")
        if re.search(r"\bgetSession\(\)", text) and re.search(r"(?i)supabase", text) and not re.search(r"\bget(?:User|Claims)\(", text) and not re.search(r"['\"]use client['\"]", text):
            s.add("C18", "lead", rel, at(r"\bgetSession\(\)"), "Supabase getSession() is unverified on a server: use getUser() or getClaims()")
        if re.search(r"(?:^|/)middleware\.(?:ts|js)$|(?:^|/)proxy\.(?:ts|js)$", low):
            s.add("C18", "lead", rel, 1, "middleware: make sure it is not the only login check")
        if re.search(r"(?i)service_?role|sb_secret_|SUPABASE_SECRET", text) and re.search(r"(?i)\btools?\b\s*[:=(\[]|\btool\(", text):
            s.add("C16", "strong", rel, at(r"(?i)service_?role|sb_secret_|SUPABASE_SECRET"), "AI tools holding a key that skips RLS")
        if re.search(r"(?i)openai|anthropic|\bgenerateText\(|\bstreamText\(|langchain|gemini", text) and re.search(r"(?i)\bprompt\b|messages\s*[:=]", text):
            s.add("C7", "lead", rel, at(r"(?i)\bprompt\b|messages\s*[:=]"), "LLM call: what untrusted text goes in, and where does the reply go?")
    if (suffix == ".conf" or "nginx" in low) and re.search(r"listen[^;]*\bhttp2\b|http2\s+on", text):
        s.add("A1", "lead", rel, at(r"http2"), "server terminates HTTP/2: check its version and stream limits")
        m = re.search(r"keepalive_requests\s+(\d+)|http2_max_concurrent_streams\s+(\d+)", text)
        if m and int(m.group(1) or m.group(2)) > 1000:
            s.add("A1", "strong", rel, at(r"keepalive_requests|http2_max_concurrent"), "very high HTTP/2 limits", m.group(0))


def version_tuple(v):
    m = re.match(r"\D*(\d+)\.(\d+)\.(\d+)(-)?", v or "")
    return (int(m[1]), int(m[2]), int(m[3]), 0 if m[4] else 1) if m else None


def scan_versions(s, manifests):
    floors_file = Path(__file__).with_name("version_floors.json")
    data = json.loads(floors_file.read_text(encoding="utf-8"))
    for path, rel in manifests:
        try:
            doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        except (ValueError, OSError):
            continue
        if not isinstance(doc, dict):
            continue
        found = []
        if path.name == "package-lock.json" and isinstance(doc.get("packages"), dict):
            found = [(k.rsplit("node_modules/", 1)[-1], v.get("version"), True) for k, v in doc["packages"].items() if "node_modules/" in k and isinstance(v, dict)]
        elif path.name == "package.json":
            if path.with_name("package-lock.json").exists():
                continue
            for group in ("dependencies", "devDependencies"):
                if isinstance(doc.get(group), dict):
                    found += [(k, v, False) for k, v in doc[group].items() if isinstance(v, str)]
        for name, raw, exact in found:
            rule, ver = data["npm"].get(name), version_tuple(raw)
            if not rule or not ver:
                continue
            floor = rule["floors"].get(f"{ver[0]}.{ver[1]}") or rule["floors"].get(str(ver[0]))
            bad = None
            if ver[0] < rule.get("dead_below", 0):
                bad = f"{name} {raw}: release line no longer safe"
            elif floor and ver < version_tuple(floor):
                bad = f"{name} {raw}: below {floor} (known as of {data['as_of']}; check live)"
            if bad:
                s.add(rule["id"], "strong" if exact else "lead", rel, 1, bad + ("" if exact else " - manifest range, confirm in the lockfile"))


def scan_app(root):
    s, sql_files, manifests = Scan(root), [], []
    ignore = root / ".gitignore"
    ignored = ignore.read_text(encoding="utf-8", errors="replace") if ignore.is_file() and not ignore.is_symlink() else ""
    for p in walk(root, False):
        rel, suffix, name = p.relative_to(root).as_posix(), p.suffix.lower(), p.name
        env = name.startswith(".env")
        if not (suffix in ALL or suffix in {".sql", ".sh", ".md"} or env or name in {"Dockerfile", "Procfile"}):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        s.files += 1
        if name in {"package.json", "package-lock.json"}:
            manifests.append((p, rel))
        if name in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"}:
            continue
        if env:
            sample = re.search(r"example|sample|template", name)
            if not sample and not re.search(r"(?m)^\s*/?\**/?\.env", ignored):
                s.add("C9", "strong", rel, 1, ".env file is not covered by .gitignore")
            if sample:
                s.secrets(rel, text, "an example env file")
        else:
            s.secrets(rel, text, "source code")
        for m in PUBLIC_ENV.finditer(text):
            s.add("C9", "strong", rel, text.count("\n", 0, m.start()) + 1, "secret given a browser-public prefix", m.group(0))
        if suffix == ".sql":
            sql_files.append((rel, scan_sql(s, rel, text)))
        if TESTS.search(rel):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            stripped = line.lstrip()
            if len(line) > MAX_LINE or stripped.startswith(("//", "#", "* ", "/*", "--")):
                continue
            for id_, strength, exts, rx, note in COMPILED:
                if (suffix in exts or (env and exts is ALL)) and rx.search(line):
                    s.add(id_, strength, rel, n, note, line)
        scan_file_context(s, rel, text, suffix)
    rls_gaps(s, sql_files)
    scan_versions(s, manifests)
    return s


def scan_bundle(root):
    s = Scan(root)
    for p in walk(root, True):
        if p.suffix.lower() in {".js", ".mjs", ".css", ".html", ".json", ".map", ".txt", ".hbc"}:
            s.files += 1
            s.secrets(p.relative_to(root).as_posix(), p.read_text(encoding="utf-8", errors="replace"), "code shipped to browsers")
    return s


COMPILED = [(i, st, ex, re.compile(p), n) for i, st, ex, p, n in LINE_RULES]


def order(id_):
    return (id_[0] == "A", int(id_[1:]))


def to_markdown(s, bundle):
    out = ["# Scanner leads", "", f"Files read: {s.files}. Leads: {len(s.hits)}. These are starting points to trace, not confirmed vulnerabilities.", ""]
    by = defaultdict(list)
    for h in s.hits:
        by[h["id"]].append(h)
    esc = lambda t: t.replace("|", "\\|").replace("`", "'")
    for id_ in sorted(by, key=order):
        out += [f"## {id_} {NAMES[id_]}", ""]
        for h in sorted(by[id_], key=lambda h: (h["strength"] != "strong", h["file"], h["line"])):
            out.append(f"- **{h['strength']}** `{h['file']}:{h['line']}` {esc(h['note'])}" + (f": `{esc(h['text'])}`" if h["text"] else ""))
        out.append("")
    if not bundle:
        quiet = [i for i in sorted(NAMES, key=order) if i not in by]
        out += ["## No signal: check these by hand", "", "A quiet scan does not mean safe. " + (", ".join(f"{i} {NAMES[i]}" for i in quiet) or "None.")]
    return "\n".join(out) + "\n"


def main():
    ap = argparse.ArgumentParser(description="Find leads for the 38 checks (read-only, offline).")
    ap.add_argument("app", nargs="?", help="app folder")
    ap.add_argument("--bundle", metavar="DIR", help="scan built browser code for secrets only")
    ap.add_argument("--md", help="write Markdown here")
    ap.add_argument("--json", help="write JSON here")
    a = ap.parse_args()
    if bool(a.app) == bool(a.bundle):
        ap.error("give an app folder, or --bundle DIR")
    root = Path(a.app or a.bundle).resolve()
    if not root.is_dir():
        ap.error(f"not a folder: {root}")
    s = scan_bundle(root) if a.bundle else scan_app(root)
    md = to_markdown(s, bool(a.bundle))
    if a.md:
        Path(a.md).write_text(md, encoding="utf-8")
    if a.json:
        hit = {h["id"] for h in s.hits}
        doc = {"files_read": s.files, "leads": s.hits}
        if not a.bundle:
            doc["no_signal"] = [i for i in sorted(NAMES, key=order) if i not in hit]
        Path(a.json).write_text(json.dumps(doc, indent=2), encoding="utf-8")
    if not a.md and not a.json:
        sys.stdout.write(md)
    else:
        print(f"{len(s.hits)} leads across {len({h['id'] for h in s.hits})} checks in {s.files} files")


if __name__ == "__main__":
    main()

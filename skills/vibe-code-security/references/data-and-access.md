# Data and access: C9, C10, A12, C11, C12, C13, A5

Each entry: **Risk**, **Find**, **Fix**, **Prove**.

## C9 Exposed API keys
**Risk:** anyone who opens DevTools can spend the owner's AI credits, read the database, or issue refunds.
**Find:** variables prefixed `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `EXPO_PUBLIC_`, `NUXT_PUBLIC_` are published to every visitor. Also check hard-coded strings, committed `.env` files, git history (`git log -p -S 'sk_live'`), source maps, mobile bundles and logs. Then scan the *built* output with `scan.py --bundle`: that is what attackers see.
Know which keys are meant to be public: Supabase `anon` / `sb_publishable_`, Stripe `pk_`, and Firebase web config. These are not findings, but they make RLS (A12) or security rules (C13) the only lock on the door. Supabase `service_role` / `sb_secret_`, Stripe `sk_` / `rk_`, and OpenAI, Anthropic, AWS keys and database URLs are always secret. A legacy Supabase key is a JWT: decode its payload and read `role`.
**Fix:** (1) replace the key at the provider and revoke the old one, (2) check the provider's usage log, (3) move the call behind a server route that authenticates the user, rate limits per user and caps spend, (4) add `.env*` to `.gitignore` and turn on secret scanning. Moving an AI key to an *open* proxy route changes nothing: strangers simply use the proxy. In Next.js, add `import "server-only"` to modules that read secrets.
**Prove:** rebuild, scan the bundle: zero secrets. The old key returns 401. Supabase legacy keys are being retired, so migrate to publishable and secret keys rather than reissuing old ones.

## C10 Unauthenticated endpoints (and IDOR)
**Risk:** a hidden button is not a lock. Anyone can call the route directly, or change `/invoices/41` to `/invoices/42`.
**Find:** list *every* route handler, server action (each is a public POST endpoint), tRPC procedure, edge function (`verify_jwt = false`), cron route and `/api/debug|seed|test|admin` leftover. For each, ask: (a) is there a user check, on the server? (b) does the query filter by *that user* as well as by the ID? (b) is missed far more often. Also check list endpoints, exports, file downloads, and nested IDs in bodies.
**Fix:** deny by default. Do both checks in the handler or data layer, never only in middleware:
```ts
const user = await requireUser();                       // 401 if none
const invoice = await db.invoice.findFirst({
  where: { id: params.id, ownerId: user.id },           // ownership in the query
});
if (!invoice) return new Response("Not found", { status: 404 });
```
With Supabase, call `getUser()` or `getClaims()` on the server; `getSession()` alone returns unverified cookie data. Protect cron routes with a secret compared safely (A14). Random UUIDs are not access control.
**Prove:** a test matrix of every route against: logged out, user A on A's data, user A on B's data, ordinary user on admin routes. Expect 401, 200, 404, 403.

## A12 Views bypass RLS
**Risk:** the table is locked, but a view over it runs with its *creator's* rights, usually `postgres`, so it hands every row to anyone with the public key.
**Find:** run `assets/postgres-audit.sql`. In migrations, look for `create view` without `security_invoker`, any `materialized view`, `security definer` functions, tables without `enable row level security`, `using (true)`, and policies that read `user_metadata` (users can edit it). Tables created in the dashboard are not in the migrations.
**Fix (Postgres 15+):**
```sql
alter view public.customer_summary set (security_invoker = true);
alter table public.orders enable row level security;
create policy "own rows" on public.orders for select to authenticated
  using ((select auth.uid()) = user_id);
```
Before Postgres 15, or for materialized views: move them to a schema the API does not expose, or `revoke all ... from anon, authenticated`. For `security definer` functions: `set search_path = ''`, qualify names fully, check `auth.uid()` inside, and `revoke execute ... from public, anon`. The secret key skips RLS completely, so server code using it must do its own owner checks (C10). Changing a view can hide rows that the app relied on: test the screens that use it.
**Prove:** as `anon`, then as user A, select from each view and table. A sees only A's rows.

## C11 Mass assignment
**Risk:** the form sends `name`; the attacker adds `"role":"admin"`, `"plan":"pro"` or `"user_id":"someone-else"`, and it is saved.
**Find:** `update(req.body)`, `create({ data: body })`, `{ ...body }`, `Object.assign(user, body)`, `User(**request.json())`. In Supabase apps the browser writes directly to tables: a policy "users can update their own profile" also lets them update the `role` *column* of their own row.
**Fix:** name the allowed fields: `z.object({ name: z.string().max(80) }).strict()`. Take `user_id`, `tenant_id`, `price` and `role` from the session or database, never from the request. In Postgres: `revoke update on profiles from authenticated; grant update (name, avatar_url) on profiles to authenticated;` (a column-level revoke does nothing while the table-level grant remains), or move roles to a table users cannot write.
**Prove:** send the extra field; the stored value does not change.

## C12 Unverified webhooks
**Risk:** anyone who finds the URL can post "payment succeeded" and get the product free.
**Find:** webhook routes that read `req.json()` before checking a signature, or have a `try/catch` that carries on. Also accept-if-secret-missing logic.
**Fix:** verify with the provider's SDK over the **raw body** (`await req.text()`, or `express.raw()` mounted before `express.json()`), reject old timestamps, store the event ID under a unique constraint so repeats do nothing, and fail closed when the secret is unset. For money, fetch the object back from the provider and compare amount, currency and product. Generic version: `verifyWebhook` in the helpers.
**Prove:** no signature, wrong signature, altered body and old timestamp all give 400 with no side effects; the same event twice acts once.

## C13 Public storage buckets
**Risk:** passports, invoices and voice notes readable by guessing or listing file names.
**Find:** Supabase buckets with `public = true` or `storage.objects` policies of `using (bucket_id = 'x')` with no owner check; S3 `public-read` or `Principal: "*"`; Firebase rules `allow read, write: if true` or date-based "test mode" rules, also in Firestore and Realtime Database.
**Fix:** private by default, with short-lived signed URLs issued after an ownership check. Put files under `<user id>/` and tie the policy to it: `(storage.foldername(name))[1] = (select auth.uid())::text`. Turn on S3 Block Public Access for the account. Truly public assets go in their own bucket.
**Prove:** logged out, listing and direct links fail; user B cannot read A's path; the signed URL expires.

## A5 GraphQL alias abuse
**Risk:** one HTTP request can hold a thousand aliased `login` calls, so per-request rate limits never notice. The same goes for batched arrays and deep nesting.
**Find:** a GraphQL server without limits on aliases, depth, cost and batching; rate limiting only in HTTP middleware.
**Fix:** limit all four (for example GraphQL Armor, or validation rules: about 15 aliases, depth 6 to 8, a cost ceiling, batching off). Rate limit login, reset and OTP **inside the resolver, per account**, so the transport does not matter. Authorize in resolvers, not only at the top. Turning introspection off in production is tidy, not a defence.
**Prove:** locally, a query with one alias over the limit is rejected before any resolver runs, and the sixth login attempt for an account in one request is refused.

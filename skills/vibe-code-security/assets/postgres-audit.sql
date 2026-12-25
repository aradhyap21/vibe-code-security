-- Read-only access audit for Postgres / Supabase. Changes nothing.
-- Run in the SQL editor (or psql) and read every row returned.
-- Adjust 'public' if other schemas are exposed through your API.

-- 1. Tables with Row Level Security switched off.
SELECT 'table without RLS' AS problem, n.nspname AS schema, c.relname AS name
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND NOT c.relrowsecurity
ORDER BY 3;

-- 2. Views that run with their owner's rights, and so skip the caller's RLS.
--    Materialized views cannot enforce RLS at all: keep them out of the API.
SELECT CASE c.relkind WHEN 'm' THEN 'materialized view (RLS impossible)'
            ELSE 'view bypasses RLS' END AS problem,
       n.nspname AS schema, c.relname AS name, pg_get_userbyid(c.relowner) AS runs_as
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND (c.relkind = 'm' OR (c.relkind = 'v' AND NOT COALESCE((
        SELECT bool_or(option_value::boolean) FROM pg_options_to_table(c.reloptions)
        WHERE option_name = 'security_invoker'), false)))
ORDER BY 3;

-- 3. SECURITY DEFINER functions callable by everyone, or without a fixed search_path.
SELECT 'security definer function' AS problem, n.nspname AS schema,
       p.oid::regprocedure::text AS name,
       EXISTS (SELECT 1 FROM aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a
               LEFT JOIN pg_roles r ON r.oid = a.grantee
               WHERE a.privilege_type = 'EXECUTE'
                 AND (a.grantee = 0 OR r.rolname IN ('anon', 'authenticated'))) AS callable_by_api_users,
       NOT EXISTS (SELECT 1 FROM unnest(p.proconfig) s WHERE s LIKE 'search_path=%') AS search_path_not_fixed
FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public' AND p.prosecdef
ORDER BY 3;

-- 4. Policies that let everyone through, or trust user-editable metadata.
SELECT CASE WHEN COALESCE(qual, '') || COALESCE(with_check, '') ILIKE '%user_metadata%'
            THEN 'policy trusts user_metadata (users can edit it)'
            ELSE 'policy condition is always true' END AS problem,
       schemaname AS schema, tablename || ' / ' || policyname AS name, cmd, roles, qual, with_check
FROM pg_policies
WHERE schemaname IN ('public', 'storage')
  AND (qual = 'true' OR with_check = 'true'
       OR COALESCE(qual, '') || COALESCE(with_check, '') ILIKE '%user_metadata%')
ORDER BY 3;

-- 5. RLS is on but there is no policy: safe, but the app gets no rows (often a
--    sign that the server is using the secret key everywhere instead).
SELECT 'RLS on, no policy' AS problem, n.nspname AS schema, c.relname AS name
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relrowsecurity
  AND NOT EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)
ORDER BY 3;

-- 6. Privilege columns that API users can write directly (role, is_admin, plan...).
SELECT DISTINCT 'user-writable privilege column' AS problem, table_schema AS schema,
       table_name || '.' || column_name AS name, grantee, privilege_type
FROM information_schema.column_privileges
WHERE table_schema = 'public' AND grantee IN ('anon', 'authenticated', 'PUBLIC')
  AND privilege_type IN ('INSERT', 'UPDATE')
  AND column_name ~* '^(role|roles|is_?admin|is_?staff|is_?superuser|plan|tier|credits|balance|verified|email_verified|tenant_id|org_id|permissions)$'
ORDER BY 3;

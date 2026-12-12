-- Reports the database role PostgREST switched to for the request, i.e. the
-- `role` claim of the JWT in the Authorization header. Used by the live
-- query tests to check which Authorization header reached PostgREST.
CREATE OR REPLACE FUNCTION request_role()
RETURNS TEXT
LANGUAGE sql STABLE
AS $$
    SELECT current_user::text;
$$;

GRANT EXECUTE ON FUNCTION request_role() TO anon, authenticated, service_role;

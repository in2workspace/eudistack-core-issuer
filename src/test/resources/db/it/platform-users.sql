-- =============================================================================
-- platform-users.sql
-- The platform model of EUD-380 for the integration tests, run by the DBA (the
-- container superuser) after public.tenant_registry is seeded: the application
-- connects as eudistack_app_user (NOINHERIT: it reaches a tenant schema only
-- through SET ROLE role_tenant_<slug>), the migrations run as
-- eudistack_flyway_user, and each tenant of the registry gets its role.
-- =============================================================================
-- Created by the DBA: the Flyway user has no CREATE on public, where V22 installs it
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA public;

CREATE ROLE eudistack_app_user LOGIN NOINHERIT PASSWORD 'app';
CREATE ROLE eudistack_flyway_user LOGIN PASSWORD 'flyway';
GRANT USAGE ON SCHEMA public TO eudistack_app_user, eudistack_flyway_user;
GRANT SELECT ON public.tenant_registry TO eudistack_app_user, eudistack_flyway_user;

DO $$
DECLARE
    t record;
BEGIN
    EXECUTE format('GRANT CREATE ON DATABASE %I TO eudistack_flyway_user', current_database());
    FOR t IN SELECT schema_name FROM public.tenant_registry LOOP
        EXECUTE format('CREATE ROLE %I NOLOGIN', 'role_tenant_' || t.schema_name);
        EXECUTE format('GRANT %I TO eudistack_app_user WITH INHERIT FALSE, SET TRUE', 'role_tenant_' || t.schema_name);
        EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', 'role_tenant_' || t.schema_name);
    END LOOP;
END
$$;

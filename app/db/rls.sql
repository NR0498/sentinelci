-- SentinelCI Defense-in-Depth PostgreSQL Row-Level Security (RLS) Policies
-- Apply on PostgreSQL 16+ production databases. Application sessions set:
--   SET LOCAL app.current_organization_id = '<org-uuid>';

ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS projects_tenant_isolation ON projects;
CREATE POLICY projects_tenant_isolation ON projects
    USING (organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid);

ALTER TABLE cache_entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE cache_entries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cache_entries_tenant_isolation ON cache_entries;
CREATE POLICY cache_entries_tenant_isolation ON cache_entries
    USING (organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid);

ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_logs_tenant_isolation ON audit_logs;
CREATE POLICY audit_logs_tenant_isolation ON audit_logs
    USING (organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid);

ALTER TABLE pipeline_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE pipeline_runs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pipeline_runs_tenant_isolation ON pipeline_runs;
CREATE POLICY pipeline_runs_tenant_isolation ON pipeline_runs
    USING (
        EXISTS (
            SELECT 1 FROM projects p
            WHERE p.id = pipeline_runs.project_id
              AND p.organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
        )
    );

ALTER TABLE security_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_findings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS security_findings_tenant_isolation ON security_findings;
CREATE POLICY security_findings_tenant_isolation ON security_findings
    USING (
        EXISTS (
            SELECT 1 FROM projects p
            WHERE p.id = security_findings.project_id
              AND p.organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
        )
    );

ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
ALTER TABLE secrets FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS secrets_tenant_isolation ON secrets;
CREATE POLICY secrets_tenant_isolation ON secrets
    USING (
        EXISTS (
            SELECT 1 FROM projects p
            WHERE p.id = secrets.project_id
              AND p.organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
        )
    );

ALTER TABLE finding_waivers ENABLE ROW LEVEL SECURITY;
ALTER TABLE finding_waivers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS finding_waivers_tenant_isolation ON finding_waivers;
CREATE POLICY finding_waivers_tenant_isolation ON finding_waivers
    USING (
        EXISTS (
            SELECT 1 FROM projects p
            WHERE p.id = finding_waivers.project_id
              AND p.organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
        )
    );

ALTER TABLE notification_channels ENABLE ROW LEVEL SECURITY;
ALTER TABLE notification_channels FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS notification_channels_tenant_isolation ON notification_channels;
CREATE POLICY notification_channels_tenant_isolation ON notification_channels
    USING (
        EXISTS (
            SELECT 1 FROM projects p
            WHERE p.id = notification_channels.project_id
              AND p.organization_id = NULLIF(current_setting('app.current_organization_id', true), '')::uuid
        )
    );

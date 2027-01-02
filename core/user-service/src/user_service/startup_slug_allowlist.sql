-- Forward-only: replace fixed slug CHECK with allowlist table; never delete org rows.
CREATE TABLE startup_organization_slug_allowlist (
    slug text PRIMARY KEY CHECK (slug ~ '^[a-z][a-z0-9.-]{0,63}$')
);

INSERT INTO startup_organization_slug_allowlist (slug) VALUES
    ('hyperme.sh'),
    ('example')
ON CONFLICT DO NOTHING;

INSERT INTO startup_organization_slug_allowlist (slug)
SELECT DISTINCT slug FROM startup_organizations
ON CONFLICT DO NOTHING;

ALTER TABLE startup_organizations DROP CONSTRAINT IF EXISTS startup_organizations_slug_check;

ALTER TABLE startup_organizations
    ADD CONSTRAINT startup_organizations_slug_fkey
    FOREIGN KEY (slug) REFERENCES startup_organization_slug_allowlist (slug);
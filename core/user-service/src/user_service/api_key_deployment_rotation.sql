-- Deployment credentials share the existing tenant-owned key binding.
ALTER TABLE api_key_authority_bindings
    ADD COLUMN deployment_operation text,
    ADD COLUMN deployment_rotation_id uuid,
    ADD COLUMN deployment_issued_at timestamptz,
    ADD COLUMN deployment_expires_at timestamptz,
    ADD COLUMN deployment_predecessor_id uuid,
    ADD CONSTRAINT api_key_deployment_rotation_shape CHECK (
        (deployment_operation IS NULL AND deployment_rotation_id IS NULL
            AND deployment_issued_at IS NULL AND deployment_expires_at IS NULL
            AND deployment_predecessor_id IS NULL)
        OR
        (deployment_operation IS NOT NULL AND deployment_operation IN ('contacts', 'squad-roster')
            AND deployment_rotation_id IS NOT NULL AND deployment_issued_at IS NOT NULL
            AND deployment_expires_at IS NOT NULL AND scope_kind = 'network'
            AND deployment_expires_at - deployment_issued_at
                BETWEEN INTERVAL '144 hours' AND INTERVAL '168 hours'
            AND (deployment_predecessor_id IS NULL OR deployment_predecessor_id <> key_id))
    );
CREATE UNIQUE INDEX api_key_deployment_rotation_identity
    ON api_key_authority_bindings(tenant_id, network_id, owner_sub, deployment_operation, deployment_rotation_id)
    WHERE deployment_rotation_id IS NOT NULL;

-- Retain the predecessor ID as history even if the owner later purges that key.
-- A successor is identified by its predecessor ID within the same owner scope.

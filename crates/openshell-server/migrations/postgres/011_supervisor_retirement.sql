-- A live assignment and its retirement fence share one physical route.
CREATE UNIQUE INDEX IF NOT EXISTS supervisor_assignment_route_uq ON objects (workspace, name)
WHERE object_type IN ('supervisor_instance_assignment', 'supervisor_instance_retired');

UPDATE objects SET object_type = 'supervisor_instance_retired'
WHERE object_type = 'supervisor_instance_assignment' AND (convert_from(payload, 'UTF8')::jsonb ->> 'phase') = 'retired';

CREATE INDEX IF NOT EXISTS supervisor_retirement_expiry_idx ON objects (updated_at_ms, id)
WHERE object_type = 'supervisor_instance_retired';
